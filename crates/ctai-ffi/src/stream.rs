//! Heap-owned opaque streaming sealer and opener wrappers (`0x04 StreamChunk`).

use std::sync::Arc;

use ctai_combiners::{ExpandedDecapsulationKey, parse_encapsulation_key};
use ctai_envelope::{
    AtomicStreamOpener, BoundedMemorySink, EnvelopeSuite, ExpectedContext, StreamOpener,
    StreamSealer,
};
use ctai_primitives::{
    Cnsa2Strict, CtaiError, CtaiInteropXWing, CtaiSovereignBalanced, CtaiSovereignMaxFrodo,
    CtaiSovereignMaxHqc, CtaiSovereignStreamAegis, CtaiSovereignTurboMrae,
    CtaiSovereignTurboSwMrae, DecapsulationSeed, MinimumPolicy,
};
use zeroize::{ZeroizeOnDrop, Zeroizing};

use crate::dispatch::{expanded_kem_suite_id, with_v1_drbg};
use crate::keys::{ExpandedKemState, ExpandedKemVariant};
use crate::types::{
    CTAI_DEFAULT_ATOMIC_STREAM_MAX_BYTES, CTAI_ERR_BUFFER_TOO_SMALL, CTAI_ERR_INVALID_ARGUMENT,
    CTAI_ERR_POLICY_VIOLATION, CTAI_ERR_STREAM_STATE_VIOLATION, status_from_error,
};

const MAX_ATOMIC_STREAM_OUTPUT_BYTES: usize = 256 * 1024 * 1024;

/// Suite trait mapping concrete stream sealers/openers into type-erased FFI variants.
pub(crate) trait StreamSuiteExt: EnvelopeSuite {
    fn wrap_sealer(sealer: StreamSealer<Self>) -> SealerVariant;
    fn wrap_opener(opener: OwnedStreamOpener<Self>) -> OpenerVariant;
}

impl StreamSuiteExt for CtaiSovereignMaxHqc {
    fn wrap_sealer(sealer: StreamSealer<Self>) -> SealerVariant {
        SealerVariant::Hqc(sealer)
    }
    fn wrap_opener(opener: OwnedStreamOpener<Self>) -> OpenerVariant {
        OpenerVariant::Hqc(opener)
    }
}

impl StreamSuiteExt for CtaiSovereignMaxFrodo {
    fn wrap_sealer(sealer: StreamSealer<Self>) -> SealerVariant {
        SealerVariant::Frodo(sealer)
    }
    fn wrap_opener(opener: OwnedStreamOpener<Self>) -> OpenerVariant {
        OpenerVariant::Frodo(opener)
    }
}

impl StreamSuiteExt for CtaiSovereignBalanced {
    fn wrap_sealer(sealer: StreamSealer<Self>) -> SealerVariant {
        SealerVariant::Balanced(sealer)
    }
    fn wrap_opener(opener: OwnedStreamOpener<Self>) -> OpenerVariant {
        OpenerVariant::Balanced(opener)
    }
}

impl StreamSuiteExt for CtaiInteropXWing {
    fn wrap_sealer(sealer: StreamSealer<Self>) -> SealerVariant {
        SealerVariant::XWing(sealer)
    }
    fn wrap_opener(opener: OwnedStreamOpener<Self>) -> OpenerVariant {
        OpenerVariant::XWing(opener)
    }
}

impl StreamSuiteExt for Cnsa2Strict {
    fn wrap_sealer(sealer: StreamSealer<Self>) -> SealerVariant {
        SealerVariant::Cnsa2(sealer)
    }
    fn wrap_opener(opener: OwnedStreamOpener<Self>) -> OpenerVariant {
        OpenerVariant::Cnsa2(opener)
    }
}

impl StreamSuiteExt for CtaiSovereignTurboMrae {
    fn wrap_sealer(sealer: StreamSealer<Self>) -> SealerVariant {
        SealerVariant::TurboMrae(sealer)
    }
    fn wrap_opener(opener: OwnedStreamOpener<Self>) -> OpenerVariant {
        OpenerVariant::TurboMrae(opener)
    }
}

impl StreamSuiteExt for CtaiSovereignTurboSwMrae {
    fn wrap_sealer(sealer: StreamSealer<Self>) -> SealerVariant {
        SealerVariant::TurboSwMrae(sealer)
    }
    fn wrap_opener(opener: OwnedStreamOpener<Self>) -> OpenerVariant {
        OpenerVariant::TurboSwMrae(opener)
    }
}

impl StreamSuiteExt for CtaiSovereignStreamAegis {
    fn wrap_sealer(sealer: StreamSealer<Self>) -> SealerVariant {
        SealerVariant::StreamAegis(sealer)
    }
    fn wrap_opener(opener: OwnedStreamOpener<Self>) -> OpenerVariant {
        OpenerVariant::StreamAegis(opener)
    }
}

pub(crate) enum SealerVariant {
    Hqc(StreamSealer<CtaiSovereignMaxHqc>),
    Frodo(StreamSealer<CtaiSovereignMaxFrodo>),
    Balanced(StreamSealer<CtaiSovereignBalanced>),
    XWing(StreamSealer<CtaiInteropXWing>),
    Cnsa2(StreamSealer<Cnsa2Strict>),
    TurboMrae(StreamSealer<CtaiSovereignTurboMrae>),
    TurboSwMrae(StreamSealer<CtaiSovereignTurboSwMrae>),
    StreamAegis(StreamSealer<CtaiSovereignStreamAegis>),
}

/// Concrete heap-owned state backing opaque `CtaiStreamSealer`.
pub(crate) struct SealerState {
    variant: SealerVariant,
}

impl SealerState {
    pub(crate) fn new<S: StreamSuiteExt>(
        ek_bytes: &[u8],
        aad: &[u8],
        policy: &MinimumPolicy,
    ) -> Result<Self, i32> {
        if policy.require_sender_signature {
            return Err(CTAI_ERR_POLICY_VIOLATION);
        }
        let ek = parse_encapsulation_key::<S>(ek_bytes).map_err(status_from_error)?;
        let sealer = with_v1_drbg(|rng| {
            StreamSealer::<S>::new(rng, &ek, aad, policy).map_err(status_from_error)
        })?;
        Ok(Self {
            variant: S::wrap_sealer(sealer),
        })
    }

    pub(crate) fn seal_chunk(&mut self, plaintext: &[u8], is_final: bool) -> Result<Vec<u8>, i32> {
        with_v1_drbg(|rng| {
            let res = match &mut self.variant {
                SealerVariant::Hqc(s) => s.seal_chunk(rng, plaintext, is_final),
                SealerVariant::Frodo(s) => s.seal_chunk(rng, plaintext, is_final),
                SealerVariant::Balanced(s) => s.seal_chunk(rng, plaintext, is_final),
                SealerVariant::XWing(s) => s.seal_chunk(rng, plaintext, is_final),
                SealerVariant::Cnsa2(s) => s.seal_chunk(rng, plaintext, is_final),
                SealerVariant::TurboMrae(s) => s.seal_chunk(rng, plaintext, is_final),
                SealerVariant::TurboSwMrae(s) => s.seal_chunk(rng, plaintext, is_final),
                SealerVariant::StreamAegis(s) => s.seal_chunk(rng, plaintext, is_final),
            };
            res.map_err(status_from_error)
        })
    }

    /// Zero-alloc caller-buffer chunk sealing. On undersized `out`, returns `Err((CTAI_ERR_BUFFER_TOO_SMALL, required_len))`.
    pub(crate) fn seal_chunk_into(
        &mut self,
        plaintext: &[u8],
        is_final: bool,
        out: &mut [u8],
    ) -> Result<usize, (i32, usize)> {
        fn inner<S: EnvelopeSuite>(
            s: &mut StreamSealer<S>,
            pt: &[u8],
            is_final: bool,
            out: &mut [u8],
        ) -> Result<usize, (i32, usize)> {
            let needed = s
                .next_chunk_wire_len(pt.len())
                .map_err(|e| (status_from_error(e), 0))?;
            if out.len() < needed {
                return Err((CTAI_ERR_BUFFER_TOO_SMALL, needed));
            }
            with_v1_drbg(|rng| {
                s.seal_chunk_into(rng, pt, is_final, out)
                    .map_err(status_from_error)
            })
            .map_err(|code| (code, 0))
        }
        match &mut self.variant {
            SealerVariant::Hqc(s) => inner(s, plaintext, is_final, out),
            SealerVariant::Frodo(s) => inner(s, plaintext, is_final, out),
            SealerVariant::Balanced(s) => inner(s, plaintext, is_final, out),
            SealerVariant::XWing(s) => inner(s, plaintext, is_final, out),
            SealerVariant::Cnsa2(s) => inner(s, plaintext, is_final, out),
            SealerVariant::TurboMrae(s) => inner(s, plaintext, is_final, out),
            SealerVariant::TurboSwMrae(s) => inner(s, plaintext, is_final, out),
            SealerVariant::StreamAegis(s) => inner(s, plaintext, is_final, out),
        }
    }
}

enum OpenerBacking<S: EnvelopeSuite> {
    Seed(*mut DecapsulationSeed<S>),
    Expanded(*const ExpandedDecapsulationKey<S>),
    Empty,
}

/// Safely owns a heap-pinned `DecapsulationSeed<S>` or `Arc<ExpandedDecapsulationKey<S>>`
/// alongside a `StreamOpener<'static, S>` that borrows it.
///
/// # Soundness Invariants
/// 1. The backing pointer points to an immovable heap allocation (`Box::into_raw` or `Arc::into_raw`),
///    so its address never changes when `OwnedStreamOpener` is moved.
/// 2. No `&mut` reference to the backing key is ever created while `opener` is `Some(_)`.
/// 3. `Drop` unconditionally drops `opener` strictly BEFORE reclaiming the backing allocation.
pub(crate) struct OwnedStreamOpener<S: EnvelopeSuite> {
    opener: Option<StreamOpener<'static, S>>,
    backing: OpenerBacking<S>,
}

impl<S: EnvelopeSuite> OwnedStreamOpener<S> {
    #[allow(unsafe_code)]
    pub(crate) fn new(
        raw_seed: Zeroizing<[u8; 64]>,
        recipient_epoch: u32,
        aad: Vec<u8>,
        policy: MinimumPolicy,
    ) -> Result<Self, CtaiError> {
        let seed = DecapsulationSeed::<S>::from_seed(*raw_seed, recipient_epoch);
        let seed_ptr = Box::into_raw(Box::new(seed));
        let mut owned = Self {
            opener: None,
            backing: OpenerBacking::Seed(seed_ptr),
        };
        // SAFETY: `seed_ptr` points to an initialized, immovable heap `DecapsulationSeed<S>`.
        // `owned`'s `Drop` ensures `opener` is dropped strictly before `seed_ptr` is freed.
        let seed_ref: &'static DecapsulationSeed<S> = unsafe { &*seed_ptr };
        owned.opener = Some(StreamOpener::new(seed_ref, aad, policy)?);
        Ok(owned)
    }

    #[allow(unsafe_code)]
    pub(crate) fn new_expanded(
        dk: Arc<ExpandedDecapsulationKey<S>>,
        aad: Vec<u8>,
        policy: MinimumPolicy,
    ) -> Result<Self, CtaiError> {
        let dk_ptr = Arc::into_raw(dk);
        let mut owned = Self {
            opener: None,
            backing: OpenerBacking::Expanded(dk_ptr),
        };
        // SAFETY: `dk_ptr` holds a strong `Arc` reference keeping the immutable heap allocation
        // pinned until `drop_backing` runs strictly after `opener` is dropped.
        let dk_ref: &'static ExpandedDecapsulationKey<S> = unsafe { &*dk_ptr };
        owned.opener = Some(StreamOpener::new_expanded(dk_ref, aad, policy)?);
        Ok(owned)
    }

    fn open_chunk(&mut self, chunk: &[u8]) -> Result<Zeroizing<Vec<u8>>, CtaiError> {
        let opener = self
            .opener
            .as_mut()
            .ok_or(CtaiError::StreamStateViolation)?;
        opener.open_chunk(chunk)
    }

    fn open_chunk_into(&mut self, chunk: &[u8], out: &mut [u8]) -> Result<usize, (i32, usize)> {
        let opener = self
            .opener
            .as_mut()
            .ok_or((CTAI_ERR_STREAM_STATE_VIOLATION, 0))?;
        let needed = opener
            .peek_chunk_plaintext_len(chunk)
            .map_err(|e| (status_from_error(e), 0))?;
        if out.len() < needed {
            return Err((CTAI_ERR_BUFFER_TOO_SMALL, needed));
        }
        opener
            .open_chunk_into(chunk, out)
            .map_err(|e| (status_from_error(e), 0))
    }

    fn finish(&mut self) -> Result<(), CtaiError> {
        let opener = self.opener.take().ok_or(CtaiError::StreamStateViolation)?;
        let res = opener.finish();
        self.drop_backing();
        res
    }

    #[allow(unsafe_code)]
    fn drop_backing(&mut self) {
        let backing = core::mem::replace(&mut self.backing, OpenerBacking::Empty);
        match backing {
            OpenerBacking::Seed(ptr) if !ptr.is_null() => {
                // SAFETY: `self.opener` has already been dropped or taken; `ptr` came from `Box::into_raw`.
                unsafe {
                    drop(Box::from_raw(ptr));
                }
            }
            OpenerBacking::Expanded(ptr) if !ptr.is_null() => {
                // SAFETY: `self.opener` has already been dropped or taken; `ptr` came from `Arc::into_raw`.
                unsafe {
                    drop(Arc::from_raw(ptr));
                }
            }
            _ => {}
        }
    }
}

impl<S: EnvelopeSuite> Drop for OwnedStreamOpener<S> {
    fn drop(&mut self) {
        // Drop `opener` FIRST so the `'static` shared borrow ends before backing is reclaimed.
        self.opener = None;
        self.drop_backing();
    }
}

pub(crate) enum OpenerVariant {
    Hqc(OwnedStreamOpener<CtaiSovereignMaxHqc>),
    Frodo(OwnedStreamOpener<CtaiSovereignMaxFrodo>),
    Balanced(OwnedStreamOpener<CtaiSovereignBalanced>),
    XWing(OwnedStreamOpener<CtaiInteropXWing>),
    Cnsa2(OwnedStreamOpener<Cnsa2Strict>),
    TurboMrae(OwnedStreamOpener<CtaiSovereignTurboMrae>),
    TurboSwMrae(OwnedStreamOpener<CtaiSovereignTurboSwMrae>),
    StreamAegis(OwnedStreamOpener<CtaiSovereignStreamAegis>),
}

/// Concrete heap-owned state backing opaque `CtaiStreamOpener`.
pub(crate) struct OpenerState {
    variant: Option<OpenerVariant>,
}

impl OpenerState {
    pub(crate) fn new<S: StreamSuiteExt>(
        raw_seed: Zeroizing<[u8; 64]>,
        recipient_epoch: u32,
        aad: Vec<u8>,
        policy: MinimumPolicy,
    ) -> Result<Self, i32> {
        if policy.require_sender_signature {
            return Err(CTAI_ERR_POLICY_VIOLATION);
        }
        let owned = OwnedStreamOpener::<S>::new(raw_seed, recipient_epoch, aad, policy)
            .map_err(status_from_error)?;
        Ok(Self {
            variant: Some(S::wrap_opener(owned)),
        })
    }

    pub(crate) fn new_expanded(
        key: &ExpandedKemState,
        aad: Vec<u8>,
        policy: MinimumPolicy,
    ) -> Result<Self, i32> {
        if policy.require_sender_signature {
            return Err(CTAI_ERR_POLICY_VIOLATION);
        }
        let variant = match &key.variant {
            ExpandedKemVariant::Hqc(dk) => OpenerVariant::Hqc(
                OwnedStreamOpener::new_expanded(Arc::clone(dk), aad, policy)
                    .map_err(status_from_error)?,
            ),
            ExpandedKemVariant::Frodo(dk) => OpenerVariant::Frodo(
                OwnedStreamOpener::new_expanded(Arc::clone(dk), aad, policy)
                    .map_err(status_from_error)?,
            ),
            ExpandedKemVariant::Balanced(dk) => OpenerVariant::Balanced(
                OwnedStreamOpener::new_expanded(Arc::clone(dk), aad, policy)
                    .map_err(status_from_error)?,
            ),
            ExpandedKemVariant::XWing(dk) => OpenerVariant::XWing(
                OwnedStreamOpener::new_expanded(Arc::clone(dk), aad, policy)
                    .map_err(status_from_error)?,
            ),
            ExpandedKemVariant::Cnsa2(dk) => OpenerVariant::Cnsa2(
                OwnedStreamOpener::new_expanded(Arc::clone(dk), aad, policy)
                    .map_err(status_from_error)?,
            ),
            ExpandedKemVariant::TurboMrae(dk) => OpenerVariant::TurboMrae(
                OwnedStreamOpener::new_expanded(Arc::clone(dk), aad, policy)
                    .map_err(status_from_error)?,
            ),
            ExpandedKemVariant::TurboSwMrae(dk) => OpenerVariant::TurboSwMrae(
                OwnedStreamOpener::new_expanded(Arc::clone(dk), aad, policy)
                    .map_err(status_from_error)?,
            ),
            ExpandedKemVariant::StreamAegis(dk) => OpenerVariant::StreamAegis(
                OwnedStreamOpener::new_expanded(Arc::clone(dk), aad, policy)
                    .map_err(status_from_error)?,
            ),
        };
        Ok(Self {
            variant: Some(variant),
        })
    }

    pub(crate) fn open_chunk(&mut self, chunk: &[u8]) -> Result<Zeroizing<Vec<u8>>, i32> {
        let Some(variant) = self.variant.as_mut() else {
            return Err(CTAI_ERR_STREAM_STATE_VIOLATION);
        };
        let res = match variant {
            OpenerVariant::Hqc(o) => o.open_chunk(chunk),
            OpenerVariant::Frodo(o) => o.open_chunk(chunk),
            OpenerVariant::Balanced(o) => o.open_chunk(chunk),
            OpenerVariant::XWing(o) => o.open_chunk(chunk),
            OpenerVariant::Cnsa2(o) => o.open_chunk(chunk),
            OpenerVariant::TurboMrae(o) => o.open_chunk(chunk),
            OpenerVariant::TurboSwMrae(o) => o.open_chunk(chunk),
            OpenerVariant::StreamAegis(o) => o.open_chunk(chunk),
        };
        res.map_err(status_from_error)
    }

    pub(crate) fn open_chunk_into(
        &mut self,
        chunk: &[u8],
        out: &mut [u8],
    ) -> Result<usize, (i32, usize)> {
        let Some(variant) = self.variant.as_mut() else {
            return Err((CTAI_ERR_STREAM_STATE_VIOLATION, 0));
        };
        match variant {
            OpenerVariant::Hqc(o) => o.open_chunk_into(chunk, out),
            OpenerVariant::Frodo(o) => o.open_chunk_into(chunk, out),
            OpenerVariant::Balanced(o) => o.open_chunk_into(chunk, out),
            OpenerVariant::XWing(o) => o.open_chunk_into(chunk, out),
            OpenerVariant::Cnsa2(o) => o.open_chunk_into(chunk, out),
            OpenerVariant::TurboMrae(o) => o.open_chunk_into(chunk, out),
            OpenerVariant::TurboSwMrae(o) => o.open_chunk_into(chunk, out),
            OpenerVariant::StreamAegis(o) => o.open_chunk_into(chunk, out),
        }
    }

    pub(crate) fn finish(&mut self) -> Result<(), i32> {
        let Some(mut variant) = self.variant.take() else {
            return Err(CTAI_ERR_STREAM_STATE_VIOLATION);
        };
        let res = match &mut variant {
            OpenerVariant::Hqc(o) => o.finish(),
            OpenerVariant::Frodo(o) => o.finish(),
            OpenerVariant::Balanced(o) => o.finish(),
            OpenerVariant::XWing(o) => o.finish(),
            OpenerVariant::Cnsa2(o) => o.finish(),
            OpenerVariant::TurboMrae(o) => o.finish(),
            OpenerVariant::TurboSwMrae(o) => o.finish(),
            OpenerVariant::StreamAegis(o) => o.finish(),
        };
        res.map_err(status_from_error)
    }
}

/// Extracts the authenticated `is_final` flag (`0` or `1`) from a `0x04 = StreamChunk` wire
/// frame that has already passed cryptographic authentication in `AtomicStreamOpener::push_chunk`.
fn authenticated_chunk_is_final(chunk_wire: &[u8]) -> Result<bool, CtaiError> {
    let ext_len_bytes: [u8; 2] = chunk_wire
        .get(14..16)
        .ok_or(CtaiError::MalformedHeader)?
        .try_into()
        .map_err(|_| CtaiError::MalformedHeader)?;
    let ext_len = usize::from(u16::from_be_bytes(ext_len_bytes));
    let is_final_offset = 16usize
        .checked_add(ext_len)
        .and_then(|n| n.checked_add(16 + 8))
        .ok_or(CtaiError::MalformedHeader)?;
    match chunk_wire.get(is_final_offset).copied() {
        Some(0) => Ok(false),
        Some(1) => Ok(true),
        _ => Err(CtaiError::MalformedHeader),
    }
}

/// Safely owns an `AtomicStreamOpener<'static, S, BoundedMemorySink>` paired with its
/// reference-counted `Arc<ExpandedDecapsulationKey<S>>` backing via `OwnedStreamOpener`.
///
/// `Drop` unconditionally drops `atomic` (aborting/zeroizing any staged bytes and releasing
/// the `'static` shared borrow on `ExpandedDecapsulationKey<S>`) strictly BEFORE `backing`
/// decrements the `Arc` reference count.
pub(crate) struct OwnedAtomicStreamOpener<S: EnvelopeSuite> {
    atomic: Option<AtomicStreamOpener<'static, S, BoundedMemorySink>>,
    backing: OwnedStreamOpener<S>,
}

impl<S: EnvelopeSuite> OwnedAtomicStreamOpener<S> {
    fn new_expanded(
        dk: Arc<ExpandedDecapsulationKey<S>>,
        canonical_aad: Vec<u8>,
        policy: MinimumPolicy,
        max_output_bytes: usize,
    ) -> Result<Self, CtaiError> {
        let mut backing = OwnedStreamOpener::<S>::new_expanded(dk, canonical_aad, policy)?;
        let raw_opener = backing
            .opener
            .take()
            .ok_or(CtaiError::StreamStateViolation)?;
        let sink = BoundedMemorySink::new(max_output_bytes);
        let atomic = AtomicStreamOpener::from_opener(raw_opener, sink);
        Ok(Self {
            atomic: Some(atomic),
            backing,
        })
    }

    fn push_chunk(&mut self, chunk: &[u8]) -> Result<bool, CtaiError> {
        let Some(atomic) = self.atomic.as_mut() else {
            return Err(CtaiError::StreamStateViolation);
        };
        let _pt_len = atomic.push_chunk(chunk)?;
        match authenticated_chunk_is_final(chunk) {
            Ok(is_final) => Ok(is_final),
            Err(err) => {
                self.atomic = None;
                Err(err)
            }
        }
    }

    fn finish_and_commit(&mut self) -> Result<Zeroizing<Vec<u8>>, CtaiError> {
        let Some(atomic) = self.atomic.take() else {
            return Err(CtaiError::StreamStateViolation);
        };
        let res = atomic.finish_and_commit().map(|(pt, _receipt)| pt);
        self.backing.drop_backing();
        res
    }
}

impl<S: EnvelopeSuite> Drop for OwnedAtomicStreamOpener<S> {
    fn drop(&mut self) {
        self.atomic = None;
        self.backing.drop_backing();
    }
}

impl<S: EnvelopeSuite> ZeroizeOnDrop for OwnedAtomicStreamOpener<S> {}

pub(crate) enum AtomicOpenerVariant {
    Hqc(OwnedAtomicStreamOpener<CtaiSovereignMaxHqc>),
    Frodo(OwnedAtomicStreamOpener<CtaiSovereignMaxFrodo>),
    Balanced(OwnedAtomicStreamOpener<CtaiSovereignBalanced>),
    XWing(OwnedAtomicStreamOpener<CtaiInteropXWing>),
    Cnsa2(OwnedAtomicStreamOpener<Cnsa2Strict>),
    TurboMrae(OwnedAtomicStreamOpener<CtaiSovereignTurboMrae>),
    TurboSwMrae(OwnedAtomicStreamOpener<CtaiSovereignTurboSwMrae>),
    StreamAegis(OwnedAtomicStreamOpener<CtaiSovereignStreamAegis>),
}

impl ZeroizeOnDrop for AtomicOpenerVariant {}

/// Concrete heap-owned state backing opaque `CtaiAtomicStreamOpener`.
pub(crate) struct AtomicStreamOpenerState {
    variant: Option<AtomicOpenerVariant>,
}

impl ZeroizeOnDrop for AtomicStreamOpenerState {}

impl AtomicStreamOpenerState {
    pub(crate) fn new_expanded(
        suite_id: u16,
        key: &ExpandedKemState,
        canonical_ctx_aad: &[u8],
        max_output_bytes: usize,
        policy: MinimumPolicy,
    ) -> Result<Self, i32> {
        if expanded_kem_suite_id(key) != suite_id {
            return Err(CTAI_ERR_INVALID_ARGUMENT);
        }
        if policy.require_sender_signature {
            return Err(CTAI_ERR_POLICY_VIOLATION);
        }
        let expected_ctx =
            ExpectedContext::from_canonical_aad(canonical_ctx_aad).map_err(status_from_error)?;
        let aad = expected_ctx.to_canonical_aad().map_err(status_from_error)?;
        let cap = if max_output_bytes == 0 {
            CTAI_DEFAULT_ATOMIC_STREAM_MAX_BYTES
        } else if max_output_bytes > MAX_ATOMIC_STREAM_OUTPUT_BYTES {
            return Err(CTAI_ERR_INVALID_ARGUMENT);
        } else {
            max_output_bytes
        };
        let variant = match &key.variant {
            ExpandedKemVariant::Hqc(dk) => AtomicOpenerVariant::Hqc(
                OwnedAtomicStreamOpener::new_expanded(Arc::clone(dk), aad, policy, cap)
                    .map_err(status_from_error)?,
            ),
            ExpandedKemVariant::Frodo(dk) => AtomicOpenerVariant::Frodo(
                OwnedAtomicStreamOpener::new_expanded(Arc::clone(dk), aad, policy, cap)
                    .map_err(status_from_error)?,
            ),
            ExpandedKemVariant::Balanced(dk) => AtomicOpenerVariant::Balanced(
                OwnedAtomicStreamOpener::new_expanded(Arc::clone(dk), aad, policy, cap)
                    .map_err(status_from_error)?,
            ),
            ExpandedKemVariant::XWing(dk) => AtomicOpenerVariant::XWing(
                OwnedAtomicStreamOpener::new_expanded(Arc::clone(dk), aad, policy, cap)
                    .map_err(status_from_error)?,
            ),
            ExpandedKemVariant::Cnsa2(dk) => AtomicOpenerVariant::Cnsa2(
                OwnedAtomicStreamOpener::new_expanded(Arc::clone(dk), aad, policy, cap)
                    .map_err(status_from_error)?,
            ),
            ExpandedKemVariant::TurboMrae(dk) => AtomicOpenerVariant::TurboMrae(
                OwnedAtomicStreamOpener::new_expanded(Arc::clone(dk), aad, policy, cap)
                    .map_err(status_from_error)?,
            ),
            ExpandedKemVariant::TurboSwMrae(dk) => AtomicOpenerVariant::TurboSwMrae(
                OwnedAtomicStreamOpener::new_expanded(Arc::clone(dk), aad, policy, cap)
                    .map_err(status_from_error)?,
            ),
            ExpandedKemVariant::StreamAegis(dk) => AtomicOpenerVariant::StreamAegis(
                OwnedAtomicStreamOpener::new_expanded(Arc::clone(dk), aad, policy, cap)
                    .map_err(status_from_error)?,
            ),
        };
        Ok(Self {
            variant: Some(variant),
        })
    }

    pub(crate) fn push_chunk(&mut self, chunk: &[u8]) -> Result<bool, i32> {
        let Some(variant) = self.variant.as_mut() else {
            return Err(CTAI_ERR_STREAM_STATE_VIOLATION);
        };
        let res = match variant {
            AtomicOpenerVariant::Hqc(o) => o.push_chunk(chunk),
            AtomicOpenerVariant::Frodo(o) => o.push_chunk(chunk),
            AtomicOpenerVariant::Balanced(o) => o.push_chunk(chunk),
            AtomicOpenerVariant::XWing(o) => o.push_chunk(chunk),
            AtomicOpenerVariant::Cnsa2(o) => o.push_chunk(chunk),
            AtomicOpenerVariant::TurboMrae(o) => o.push_chunk(chunk),
            AtomicOpenerVariant::TurboSwMrae(o) => o.push_chunk(chunk),
            AtomicOpenerVariant::StreamAegis(o) => o.push_chunk(chunk),
        };
        res.map_err(status_from_error)
    }

    pub(crate) fn finish_and_commit(&mut self) -> Result<Zeroizing<Vec<u8>>, i32> {
        let Some(mut variant) = self.variant.take() else {
            return Err(CTAI_ERR_STREAM_STATE_VIOLATION);
        };
        let res = match &mut variant {
            AtomicOpenerVariant::Hqc(o) => o.finish_and_commit(),
            AtomicOpenerVariant::Frodo(o) => o.finish_and_commit(),
            AtomicOpenerVariant::Balanced(o) => o.finish_and_commit(),
            AtomicOpenerVariant::XWing(o) => o.finish_and_commit(),
            AtomicOpenerVariant::Cnsa2(o) => o.finish_and_commit(),
            AtomicOpenerVariant::TurboMrae(o) => o.finish_and_commit(),
            AtomicOpenerVariant::TurboSwMrae(o) => o.finish_and_commit(),
            AtomicOpenerVariant::StreamAegis(o) => o.finish_and_commit(),
        };
        res.map_err(status_from_error)
    }
}
