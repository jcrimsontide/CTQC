//! Heap-owned opaque streaming sealer and opener wrappers (`0x04 StreamChunk`).

use core::ptr;

use ctai_combiners::parse_encapsulation_key;
use ctai_envelope::{EnvelopeSuite, StreamOpener, StreamSealer};
use ctai_primitives::drbg::{CtaiDrbg, OsEntropy};
use ctai_primitives::{
    Cnsa2Strict, CtaiError, CtaiInteropXWing, CtaiSovereignBalanced, CtaiSovereignMaxFrodo,
    CtaiSovereignMaxHqc, DecapsulationSeed, MinimumPolicy,
};
use zeroize::Zeroizing;

use crate::types::{CTAI_ERR_POLICY_VIOLATION, CTAI_ERR_STREAM_STATE_VIOLATION, status_from_error};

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

pub(crate) enum SealerVariant {
    Hqc(StreamSealer<CtaiSovereignMaxHqc>),
    Frodo(StreamSealer<CtaiSovereignMaxFrodo>),
    Balanced(StreamSealer<CtaiSovereignBalanced>),
    XWing(StreamSealer<CtaiInteropXWing>),
    Cnsa2(StreamSealer<Cnsa2Strict>),
}

/// Concrete heap-owned state backing opaque `CtaiStreamSealer`.
pub(crate) struct SealerState {
    variant: SealerVariant,
    rng: CtaiDrbg<OsEntropy>,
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
        let mut rng = CtaiDrbg::new_from_entropy(OsEntropy).map_err(status_from_error)?;
        let sealer =
            StreamSealer::<S>::new(&mut rng, &ek, aad, policy).map_err(status_from_error)?;
        Ok(Self {
            variant: S::wrap_sealer(sealer),
            rng,
        })
    }

    pub(crate) fn seal_chunk(&mut self, plaintext: &[u8], is_final: bool) -> Result<Vec<u8>, i32> {
        let res = match &mut self.variant {
            SealerVariant::Hqc(s) => s.seal_chunk(&mut self.rng, plaintext, is_final),
            SealerVariant::Frodo(s) => s.seal_chunk(&mut self.rng, plaintext, is_final),
            SealerVariant::Balanced(s) => s.seal_chunk(&mut self.rng, plaintext, is_final),
            SealerVariant::XWing(s) => s.seal_chunk(&mut self.rng, plaintext, is_final),
            SealerVariant::Cnsa2(s) => s.seal_chunk(&mut self.rng, plaintext, is_final),
        };
        res.map_err(status_from_error)
    }
}

/// Safely owns a heap-pinned `DecapsulationSeed<S>` alongside a `StreamOpener<'static, S>`
/// that borrows it.
///
/// # Soundness Invariants
/// 1. `seed_ptr` points to a separate heap allocation created via `Box::into_raw`, so its address
///    never changes when `OwnedStreamOpener` is moved.
/// 2. No `&mut DecapsulationSeed<S>` reference is ever created while `opener` is `Some(_)`.
/// 3. `Drop` unconditionally drops `opener` (destroying all borrows into `seed_ptr`) strictly
///    BEFORE reclaiming `Box::from_raw(seed_ptr)` (which runs `ZeroizeOnDrop` and frees).
pub(crate) struct OwnedStreamOpener<S: EnvelopeSuite> {
    opener: Option<StreamOpener<'static, S>>,
    seed_ptr: *mut DecapsulationSeed<S>,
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
            seed_ptr,
        };
        // SAFETY: `owned.seed_ptr` points to an initialized, immovable heap `DecapsulationSeed<S>`.
        // `owned`'s `Drop` ensures `opener` is dropped strictly before `seed_ptr` is freed.
        let seed_ref: &'static DecapsulationSeed<S> = unsafe { &*owned.seed_ptr };
        owned.opener = Some(StreamOpener::new(seed_ref, aad, policy)?);
        Ok(owned)
    }

    fn open_chunk(&mut self, chunk: &[u8]) -> Result<Zeroizing<Vec<u8>>, CtaiError> {
        let opener = self
            .opener
            .as_mut()
            .ok_or(CtaiError::StreamStateViolation)?;
        opener.open_chunk(chunk)
    }

    fn finish(&mut self) -> Result<(), CtaiError> {
        let opener = self.opener.take().ok_or(CtaiError::StreamStateViolation)?;
        let res = opener.finish();
        self.drop_seed();
        res
    }

    #[allow(unsafe_code)]
    fn drop_seed(&mut self) {
        if !self.seed_ptr.is_null() {
            let ptr = self.seed_ptr;
            self.seed_ptr = ptr::null_mut();
            // SAFETY: `self.opener` has already been dropped or taken, so zero references into
            // `ptr` remain. `ptr` originated from `Box::into_raw` and is freed at most once.
            unsafe {
                drop(Box::from_raw(ptr));
            }
        }
    }
}

impl<S: EnvelopeSuite> Drop for OwnedStreamOpener<S> {
    fn drop(&mut self) {
        // Drop `opener` FIRST so the `'static` shared borrow ends before `seed_ptr` is freed.
        self.opener = None;
        self.drop_seed();
    }
}

pub(crate) enum OpenerVariant {
    Hqc(OwnedStreamOpener<CtaiSovereignMaxHqc>),
    Frodo(OwnedStreamOpener<CtaiSovereignMaxFrodo>),
    Balanced(OwnedStreamOpener<CtaiSovereignBalanced>),
    XWing(OwnedStreamOpener<CtaiInteropXWing>),
    Cnsa2(OwnedStreamOpener<Cnsa2Strict>),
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
        };
        res.map_err(status_from_error)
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
        };
        res.map_err(status_from_error)
    }
}
