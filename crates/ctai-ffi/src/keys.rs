//! Heap-owned opaque cached key handles (`CtaiExpandedKemKey` and `CtaiPreparedSigKey`).
//!
//! Both handles are immutable once constructed and safe to share concurrently across threads
//! (`Send + Sync`). All inner secret material zeroizes unconditionally on drop.

#![forbid(unsafe_code)]

use std::sync::Arc;

use ctai_combiners::{ExpandedDecapsulationKey, PreparedSigningKey};
use ctai_primitives::{
    Cnsa2Strict, CtaiInteropXWing, CtaiSovereignBalanced, CtaiSovereignMaxFrodo,
    CtaiSovereignMaxHqc, CtaiSovereignStreamAegis, CtaiSovereignTurboMrae,
    CtaiSovereignTurboSwMrae, DecapsulationSeed, SigningSeed,
};
use zeroize::Zeroizing;

use crate::types::{
    CTAI_ERR_INVALID_ARGUMENT, CTAI_SUITE_CNSA2_STRICT, CTAI_SUITE_INTEROP_XWING,
    CTAI_SUITE_SOVEREIGN_BALANCED, CTAI_SUITE_SOVEREIGN_MAX_FRODO, CTAI_SUITE_SOVEREIGN_MAX_HQC,
    CTAI_SUITE_SOVEREIGN_STREAM_AEGIS, CTAI_SUITE_SOVEREIGN_TURBO_MRAE,
    CTAI_SUITE_SOVEREIGN_TURBO_SW_MRAE, status_from_error,
};

pub(crate) enum ExpandedKemVariant {
    Hqc(Arc<ExpandedDecapsulationKey<CtaiSovereignMaxHqc>>),
    Frodo(Arc<ExpandedDecapsulationKey<CtaiSovereignMaxFrodo>>),
    Balanced(Arc<ExpandedDecapsulationKey<CtaiSovereignBalanced>>),
    XWing(Arc<ExpandedDecapsulationKey<CtaiInteropXWing>>),
    Cnsa2(Arc<ExpandedDecapsulationKey<Cnsa2Strict>>),
    TurboMrae(Arc<ExpandedDecapsulationKey<CtaiSovereignTurboMrae>>),
    TurboSwMrae(Arc<ExpandedDecapsulationKey<CtaiSovereignTurboSwMrae>>),
    StreamAegis(Arc<ExpandedDecapsulationKey<CtaiSovereignStreamAegis>>),
}

/// Concrete heap state backing opaque `CtaiExpandedKemKey`.
pub(crate) struct ExpandedKemState {
    pub(crate) variant: ExpandedKemVariant,
}

impl ExpandedKemState {
    pub(crate) fn new(
        suite_id: u16,
        raw_seed: &Zeroizing<[u8; 64]>,
        key_epoch: u32,
        cache_matrix_a: bool,
    ) -> Result<Self, i32> {
        let variant = match suite_id {
            CTAI_SUITE_SOVEREIGN_MAX_HQC => {
                let sk = DecapsulationSeed::<CtaiSovereignMaxHqc>::from_seed(**raw_seed, key_epoch);
                let dk = ExpandedDecapsulationKey::from_seed(&sk).map_err(status_from_error)?;
                ExpandedKemVariant::Hqc(Arc::new(dk))
            }
            CTAI_SUITE_SOVEREIGN_MAX_FRODO => {
                let sk =
                    DecapsulationSeed::<CtaiSovereignMaxFrodo>::from_seed(**raw_seed, key_epoch);
                let dk = ExpandedDecapsulationKey::from_seed(&sk).map_err(status_from_error)?;
                let dk = if cache_matrix_a {
                    dk.with_cached_frodo_matrix_a()
                } else {
                    dk
                };
                ExpandedKemVariant::Frodo(Arc::new(dk))
            }
            CTAI_SUITE_SOVEREIGN_BALANCED => {
                let sk =
                    DecapsulationSeed::<CtaiSovereignBalanced>::from_seed(**raw_seed, key_epoch);
                let dk = ExpandedDecapsulationKey::from_seed(&sk).map_err(status_from_error)?;
                ExpandedKemVariant::Balanced(Arc::new(dk))
            }
            CTAI_SUITE_INTEROP_XWING => {
                let sk = DecapsulationSeed::<CtaiInteropXWing>::from_seed(**raw_seed, key_epoch);
                let dk = ExpandedDecapsulationKey::from_seed(&sk).map_err(status_from_error)?;
                ExpandedKemVariant::XWing(Arc::new(dk))
            }
            CTAI_SUITE_CNSA2_STRICT => {
                let sk = DecapsulationSeed::<Cnsa2Strict>::from_seed(**raw_seed, key_epoch);
                let dk = ExpandedDecapsulationKey::from_seed(&sk).map_err(status_from_error)?;
                ExpandedKemVariant::Cnsa2(Arc::new(dk))
            }
            CTAI_SUITE_SOVEREIGN_TURBO_MRAE => {
                let sk =
                    DecapsulationSeed::<CtaiSovereignTurboMrae>::from_seed(**raw_seed, key_epoch);
                let dk = ExpandedDecapsulationKey::from_seed(&sk).map_err(status_from_error)?;
                let dk = if cache_matrix_a {
                    dk.with_cached_frodo_matrix_a()
                } else {
                    dk
                };
                ExpandedKemVariant::TurboMrae(Arc::new(dk))
            }
            CTAI_SUITE_SOVEREIGN_TURBO_SW_MRAE => {
                let sk =
                    DecapsulationSeed::<CtaiSovereignTurboSwMrae>::from_seed(**raw_seed, key_epoch);
                let dk = ExpandedDecapsulationKey::from_seed(&sk).map_err(status_from_error)?;
                let dk = if cache_matrix_a {
                    dk.with_cached_frodo_matrix_a()
                } else {
                    dk
                };
                ExpandedKemVariant::TurboSwMrae(Arc::new(dk))
            }
            CTAI_SUITE_SOVEREIGN_STREAM_AEGIS => {
                let sk =
                    DecapsulationSeed::<CtaiSovereignStreamAegis>::from_seed(**raw_seed, key_epoch);
                let dk = ExpandedDecapsulationKey::from_seed(&sk).map_err(status_from_error)?;
                let dk = if cache_matrix_a {
                    dk.with_cached_frodo_matrix_a()
                } else {
                    dk
                };
                ExpandedKemVariant::StreamAegis(Arc::new(dk))
            }
            _ => return Err(CTAI_ERR_INVALID_ARGUMENT),
        };
        Ok(Self { variant })
    }
}

pub(crate) enum PreparedSigVariant {
    Hqc(PreparedSigningKey<CtaiSovereignMaxHqc>),
    Frodo(PreparedSigningKey<CtaiSovereignMaxFrodo>),
    Balanced(PreparedSigningKey<CtaiSovereignBalanced>),
    XWing(PreparedSigningKey<CtaiInteropXWing>),
    Cnsa2(PreparedSigningKey<Cnsa2Strict>),
    TurboMrae(PreparedSigningKey<CtaiSovereignTurboMrae>),
    TurboSwMrae(PreparedSigningKey<CtaiSovereignTurboSwMrae>),
    StreamAegis(PreparedSigningKey<CtaiSovereignStreamAegis>),
}

/// Concrete heap state backing opaque `CtaiPreparedSigKey`.
pub(crate) struct PreparedSigState {
    pub(crate) variant: PreparedSigVariant,
}

impl PreparedSigState {
    pub(crate) fn new(
        suite_id: u16,
        raw_seed: &Zeroizing<[u8; 64]>,
        key_epoch: u32,
    ) -> Result<Self, i32> {
        let variant = match suite_id {
            CTAI_SUITE_SOVEREIGN_MAX_HQC => {
                let sk = SigningSeed::<CtaiSovereignMaxHqc>::from_seed(**raw_seed, key_epoch);
                let pk = PreparedSigningKey::from_seed(&sk).map_err(status_from_error)?;
                PreparedSigVariant::Hqc(pk)
            }
            CTAI_SUITE_SOVEREIGN_MAX_FRODO => {
                let sk = SigningSeed::<CtaiSovereignMaxFrodo>::from_seed(**raw_seed, key_epoch);
                let pk = PreparedSigningKey::from_seed(&sk).map_err(status_from_error)?;
                PreparedSigVariant::Frodo(pk)
            }
            CTAI_SUITE_SOVEREIGN_BALANCED => {
                let sk = SigningSeed::<CtaiSovereignBalanced>::from_seed(**raw_seed, key_epoch);
                let pk = PreparedSigningKey::from_seed(&sk).map_err(status_from_error)?;
                PreparedSigVariant::Balanced(pk)
            }
            CTAI_SUITE_INTEROP_XWING => {
                let sk = SigningSeed::<CtaiInteropXWing>::from_seed(**raw_seed, key_epoch);
                let pk = PreparedSigningKey::from_seed(&sk).map_err(status_from_error)?;
                PreparedSigVariant::XWing(pk)
            }
            CTAI_SUITE_CNSA2_STRICT => {
                let sk = SigningSeed::<Cnsa2Strict>::from_seed(**raw_seed, key_epoch);
                let pk = PreparedSigningKey::from_seed(&sk).map_err(status_from_error)?;
                PreparedSigVariant::Cnsa2(pk)
            }
            CTAI_SUITE_SOVEREIGN_TURBO_MRAE => {
                let sk = SigningSeed::<CtaiSovereignTurboMrae>::from_seed(**raw_seed, key_epoch);
                let pk = PreparedSigningKey::from_seed(&sk).map_err(status_from_error)?;
                PreparedSigVariant::TurboMrae(pk)
            }
            CTAI_SUITE_SOVEREIGN_TURBO_SW_MRAE => {
                let sk = SigningSeed::<CtaiSovereignTurboSwMrae>::from_seed(**raw_seed, key_epoch);
                let pk = PreparedSigningKey::from_seed(&sk).map_err(status_from_error)?;
                PreparedSigVariant::TurboSwMrae(pk)
            }
            CTAI_SUITE_SOVEREIGN_STREAM_AEGIS => {
                let sk = SigningSeed::<CtaiSovereignStreamAegis>::from_seed(**raw_seed, key_epoch);
                let pk = PreparedSigningKey::from_seed(&sk).map_err(status_from_error)?;
                PreparedSigVariant::StreamAegis(pk)
            }
            _ => return Err(CTAI_ERR_INVALID_ARGUMENT),
        };
        Ok(Self { variant })
    }
}
