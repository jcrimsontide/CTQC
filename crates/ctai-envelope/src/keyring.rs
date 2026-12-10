//! Four-floor split key-lifecycle keyring (`CtqcKeyring<S>`) with zero-leakage telemetry.
//!
//! Decouples the four independent cryptographic epoch floors required for zero-downtime key
//! rotation, quarantine scream tests, historical archive reads, and cryptographic destruction:
//!
//! 1. `min_seal_epoch` (new encryptions to recipient public keys)
//! 2. `min_open_epoch` (hot-path decryptions with `Primary` or `ActiveLegacy` keys)
//! 3. `min_sign_epoch` (new signatures with the unique `Primary` signing key)
//! 4. `min_verify_epoch` (signature verification against historical sender verifying keys)
//! 5. Optional `archive_open_floor` (cold archive decryption gated by [`ArchiveReadCapability`])

use alloc::boxed::Box;
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::vec::Vec;

use ctai_combiners::{ExpandedDecapsulationKey, PreparedSigningKey};
use ctai_primitives::drbg::CtaiRng;
use ctai_primitives::{
    ArchiveReadCapability, CtaiError, DecapsulationSeed, EncapsulationKey, MinimumPolicy,
    SigningSeed, SuiteId, VerifyingKey,
};
use zeroize::{ZeroizeOnDrop, Zeroizing};

use crate::EnvelopeSuite;
use crate::context::{ExpectedContext, inspect_header_untrusted};
use crate::object_api::{open_authenticated_object_expanded, seal_authenticated_object_prepared};
use crate::signed::{sign_envelope_prepared, verify_signed_envelope};

/// Four-floor key-lifecycle policy separating seal, open, sign, verify, and optional archive
/// epoch floors atop a [`MinimumPolicy`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LifecyclePolicy {
    /// Minimum recipient key epoch accepted when sealing new envelopes.
    pub min_seal_epoch: u32,
    /// Minimum recipient key epoch accepted on the hot decryption path (`<= min_seal_epoch`).
    pub min_open_epoch: u32,
    /// Minimum signing key epoch accepted when producing new signatures.
    pub min_sign_epoch: u32,
    /// Minimum verifying key epoch accepted when verifying signatures (`<= min_sign_epoch`).
    pub min_verify_epoch: u32,
    /// Optional lower decryption epoch floor permitted ONLY via [`CtqcKeyring::open_archive_authenticated`]
    /// with an explicit [`ArchiveReadCapability`] (`<= min_open_epoch` when set).
    pub archive_open_floor: Option<u32>,
    /// Underlying suite, MRAE, commitment, and size-cap policy.
    pub base_policy: MinimumPolicy,
}

impl LifecyclePolicy {
    /// Constructs and validates a four-floor [`LifecyclePolicy`].
    ///
    /// Enforces:
    /// - `min_open_epoch <= min_seal_epoch`
    /// - `min_verify_epoch <= min_sign_epoch`
    /// - `archive_open_floor <= min_open_epoch` (when `Some`)
    pub fn new(
        min_seal_epoch: u32,
        min_open_epoch: u32,
        min_sign_epoch: u32,
        min_verify_epoch: u32,
        archive_open_floor: Option<u32>,
        base_policy: MinimumPolicy,
    ) -> Result<Self, CtaiError> {
        let policy = Self {
            min_seal_epoch,
            min_open_epoch,
            min_sign_epoch,
            min_verify_epoch,
            archive_open_floor,
            base_policy,
        };
        policy.validate()?;
        Ok(policy)
    }

    /// Validates all four-floor ordering invariants.
    pub const fn validate(&self) -> Result<(), CtaiError> {
        if self.min_open_epoch > self.min_seal_epoch {
            return Err(CtaiError::PolicyViolation);
        }
        if self.min_verify_epoch > self.min_sign_epoch {
            return Err(CtaiError::PolicyViolation);
        }
        if let Some(archive_floor) = self.archive_open_floor
            && archive_floor > self.min_open_epoch
        {
            return Err(CtaiError::PolicyViolation);
        }
        Ok(())
    }

    /// Returns the derived [`MinimumPolicy`] enforcing `min_seal_epoch`.
    #[inline]
    pub const fn seal_policy(&self) -> MinimumPolicy {
        self.base_policy.with_min_key_epoch(self.min_seal_epoch)
    }

    /// Returns the derived [`MinimumPolicy`] enforcing `min_open_epoch`.
    #[inline]
    pub const fn open_policy(&self) -> MinimumPolicy {
        self.base_policy.with_min_key_epoch(self.min_open_epoch)
    }

    /// Returns the derived [`MinimumPolicy`] enforcing `min_sign_epoch`.
    #[inline]
    pub const fn sign_policy(&self) -> MinimumPolicy {
        self.base_policy.with_min_key_epoch(self.min_sign_epoch)
    }

    /// Returns the derived [`MinimumPolicy`] enforcing `min_verify_epoch`.
    #[inline]
    pub const fn verify_policy(&self) -> MinimumPolicy {
        self.base_policy.with_min_key_epoch(self.min_verify_epoch)
    }

    /// Returns the derived [`MinimumPolicy`] enforcing `archive_open_floor`, or
    /// [`CtaiError::PolicyViolation`] when archive reads are disabled.
    #[inline]
    pub const fn archive_open_policy(&self) -> Result<MinimumPolicy, CtaiError> {
        match self.archive_open_floor {
            Some(floor) => Ok(self.base_policy.with_min_key_epoch(floor)),
            None => Err(CtaiError::PolicyViolation),
        }
    }
}

/// Lifecycle state of an epoch-bound key slot inside [`CtqcKeyring`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyLifecycleState {
    /// Active key used for all new seal/sign operations and hot-path opens.
    Primary,
    /// Retired key still accepted for hot-path opens (`>= min_open_epoch`) during zero-downtime rotation.
    ActiveLegacy,
    /// Scream-test / incident-response state: rejected on ALL paths while emitting quarantine telemetry.
    Quarantined,
    /// Cold historical key: rejected on hot path; readable ONLY via [`CtqcKeyring::open_archive_authenticated`].
    ArchiveOnly,
    /// Permanently zeroized and removed; retained solely as an irreversible public-digest tombstone.
    Destroyed,
}

/// Operation tag recorded in zero-leakage [`CryptoAuditEvent`] telemetry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CryptoOperation {
    /// Authenticated object sealing (`0x01 = SingleRecip` with `StE`).
    Seal,
    /// Primary signing container emission (`0x03 = Signed`).
    Sign,
    /// Hot-path routed decryption (`Primary` or `ActiveLegacy`).
    OpenHotPath,
    /// Capability-gated historical archive decryption (`ArchiveOnly`).
    OpenArchive,
    /// Signature verification against `min_verify_epoch`.
    Verify,
    /// Keyring lifecycle state transition (`promote`, `quarantine`, `archive`, `destroy`).
    LifecycleTransition,
}

/// Zero-leakage audit telemetry record emitted by [`CtqcKeyring`].
///
/// Structurally carries ONLY non-secret scalar metadata — never key bytes, plaintext, AAD,
/// context attributes, or secret error payloads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CryptoAuditEvent {
    /// Cryptographic or lifecycle operation attempted.
    pub operation: CryptoOperation,
    /// Suite codepoint associated with the keyring.
    pub suite_id: SuiteId,
    /// Target or routed key rotation epoch.
    pub key_epoch: u32,
    /// Key lifecycle state observed at the time of the operation (`None` if epoch unknown).
    pub key_state: Option<KeyLifecycleState>,
    /// `true` iff the operation succeeded.
    pub outcome_ok: bool,
    /// Payload or wire byte length associated with the event.
    pub payload_bytes: usize,
}

/// Zero-leakage telemetry sink invoked by [`CtqcKeyring`] on operations and lifecycle transitions.
pub trait TelemetryObserver {
    /// Records a single non-secret [`CryptoAuditEvent`].
    fn record(&self, event: &CryptoAuditEvent);
}

/// Default no-op [`TelemetryObserver`] discarding audit events.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoopTelemetryObserver;

impl TelemetryObserver for NoopTelemetryObserver {
    #[inline]
    fn record(&self, _event: &CryptoAuditEvent) {}
}

impl<T: TelemetryObserver + ?Sized> TelemetryObserver for &T {
    #[inline]
    fn record(&self, event: &CryptoAuditEvent) {
        (**self).record(event);
    }
}

#[cfg(target_has_atomic = "ptr")]
impl<T: TelemetryObserver + ?Sized> TelemetryObserver for alloc::sync::Arc<T> {
    #[inline]
    fn record(&self, event: &CryptoAuditEvent) {
        (**self).record(event);
    }
}

/// Irreversible public-digest tombstone left behind after [`CtqcKeyring::destroy_epoch`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DestroyedKeyTombstone {
    /// Destroyed key rotation epoch.
    pub key_epoch: u32,
    /// `SHA3-512` bundle digest of the destroyed KEM key (if present at this epoch).
    pub kem_pk_bundle_dig: Option<[u8; 64]>,
    /// `SHA3-512` digest of the destroyed signing key (if present at this epoch).
    pub sig_pk_dig: Option<[u8; 64]>,
}

struct KeySlot<S: EnvelopeSuite> {
    kem_key: Option<ExpandedDecapsulationKey<S>>,
    signing_key: Option<PreparedSigningKey<S>>,
    state: KeyLifecycleState,
}

impl<S: EnvelopeSuite> Drop for KeySlot<S> {
    fn drop(&mut self) {
        self.kem_key = None;
        self.signing_key = None;
    }
}

impl<S: EnvelopeSuite> ZeroizeOnDrop for KeySlot<S> {}

/// Epoch-indexed, `ZeroizeOnDrop` key-lifecycle keyring enforcing four split epoch floors,
/// quarantine scream-tests, capability-gated archive reads, and irreversible destruction tombstones.
///
/// Deliberately omits `Clone` and `Debug` to prevent accidental secret duplication or logging.
pub struct CtqcKeyring<S: EnvelopeSuite> {
    policy: LifecyclePolicy,
    entries: BTreeMap<u32, KeySlot<S>>,
    primary_kem_epoch: Option<u32>,
    primary_sig_epoch: Option<u32>,
    quarantined_epochs: BTreeSet<u32>,
    destroyed_tombstones: BTreeMap<u32, DestroyedKeyTombstone>,
    observer: Option<Box<dyn TelemetryObserver + Send + Sync>>,
}

impl<S: EnvelopeSuite> Drop for CtqcKeyring<S> {
    fn drop(&mut self) {
        self.entries.clear();
        self.primary_kem_epoch = None;
        self.primary_sig_epoch = None;
    }
}

impl<S: EnvelopeSuite> ZeroizeOnDrop for CtqcKeyring<S> {}

impl<S: EnvelopeSuite> CtqcKeyring<S> {
    /// Creates an empty keyring enforcing `policy`.
    pub fn new(policy: LifecyclePolicy) -> Result<Self, CtaiError> {
        policy.validate()?;
        Ok(Self {
            policy,
            entries: BTreeMap::new(),
            primary_kem_epoch: None,
            primary_sig_epoch: None,
            quarantined_epochs: BTreeSet::new(),
            destroyed_tombstones: BTreeMap::new(),
            observer: None,
        })
    }

    /// Attaches a zero-leakage [`TelemetryObserver`] to this keyring.
    pub fn with_observer(mut self, observer: Box<dyn TelemetryObserver + Send + Sync>) -> Self {
        self.observer = Some(observer);
        self
    }

    /// Returns the active [`LifecyclePolicy`].
    #[inline]
    pub const fn policy(&self) -> &LifecyclePolicy {
        &self.policy
    }

    /// Updates the keyring's [`LifecyclePolicy`] after validating all floor invariants.
    pub fn update_policy(&mut self, new_policy: LifecyclePolicy) -> Result<(), CtaiError> {
        new_policy.validate()?;
        self.policy = new_policy;
        Ok(())
    }

    /// Returns the currently active `Primary` signing key epoch, falling back to the active
    /// `Primary` KEM key epoch when no signing primary is promoted.
    #[inline]
    pub const fn primary_epoch(&self) -> Option<u32> {
        match self.primary_sig_epoch {
            Some(ep) => Some(ep),
            None => self.primary_kem_epoch,
        }
    }

    /// Returns the currently active `Primary` KEM key epoch, if any.
    #[inline]
    pub const fn primary_kem_epoch(&self) -> Option<u32> {
        self.primary_kem_epoch
    }

    /// Returns the currently active `Primary` signing key epoch, if any.
    #[inline]
    pub const fn primary_sig_epoch(&self) -> Option<u32> {
        self.primary_sig_epoch
    }

    /// Returns the [`KeyLifecycleState`] for `epoch`, including [`KeyLifecycleState::Destroyed`]
    /// tombstones and [`KeyLifecycleState::Quarantined`] tombstones, or `None` if `epoch` has
    /// never been registered.
    pub fn epoch_state(&self, epoch: u32) -> Option<KeyLifecycleState> {
        if self.destroyed_tombstones.contains_key(&epoch) {
            return Some(KeyLifecycleState::Destroyed);
        }
        if self.quarantined_epochs.contains(&epoch) {
            return Some(KeyLifecycleState::Quarantined);
        }
        self.entries.get(&epoch).map(|slot| slot.state)
    }

    /// Returns the cached [`EncapsulationKey<S>`] for an active, non-quarantined, non-destroyed
    /// `epoch`.
    pub fn encapsulation_key(&self, epoch: u32) -> Option<&EncapsulationKey<S>> {
        if self.quarantined_epochs.contains(&epoch) {
            return None;
        }
        self.entries.get(&epoch).and_then(|slot| {
            if slot.state == KeyLifecycleState::Quarantined {
                return None;
            }
            slot.kem_key
                .as_ref()
                .map(ExpandedDecapsulationKey::encapsulation_key)
        })
    }

    /// Returns the cached [`VerifyingKey<S>`] for an active, non-quarantined, non-destroyed
    /// `epoch`.
    pub fn verifying_key(&self, epoch: u32) -> Option<&VerifyingKey<S>> {
        if self.quarantined_epochs.contains(&epoch) {
            return None;
        }
        self.entries.get(&epoch).and_then(|slot| {
            if slot.state == KeyLifecycleState::Quarantined {
                return None;
            }
            slot.signing_key
                .as_ref()
                .map(PreparedSigningKey::verifying_key)
        })
    }

    /// Returns the [`DestroyedKeyTombstone`] recorded for `epoch`, if destroyed.
    pub fn destroyed_tombstone(&self, epoch: u32) -> Option<&DestroyedKeyTombstone> {
        self.destroyed_tombstones.get(&epoch)
    }

    fn emit(
        &self,
        operation: CryptoOperation,
        key_epoch: u32,
        key_state: Option<KeyLifecycleState>,
        outcome_ok: bool,
        payload_bytes: usize,
    ) {
        if let Some(ref obs) = self.observer {
            obs.record(&CryptoAuditEvent {
                operation,
                suite_id: S::ID,
                key_epoch,
                key_state,
                outcome_ok,
                payload_bytes,
            });
        }
    }

    /// Registers a KEM decapsulation key and/or signing key in [`KeyLifecycleState::ActiveLegacy`].
    ///
    /// - Requires at least one of `kem_seed` or `signing_seed` to be `Some`.
    /// - If both are supplied, they MUST carry the exact same `key_epoch`.
    /// - Rejects duplicate epochs and previously destroyed tombstone epochs with
    ///   [`CtaiError::PolicyViolation`].
    pub fn add_legacy_key(
        &mut self,
        kem_seed: Option<&DecapsulationSeed<S>>,
        signing_seed: Option<&SigningSeed<S>>,
    ) -> Result<u32, CtaiError> {
        let epoch = match (kem_seed, signing_seed) {
            (Some(k), Some(s)) => {
                if k.key_epoch() != s.key_epoch() {
                    return Err(CtaiError::PolicyViolation);
                }
                k.key_epoch()
            }
            (Some(k), None) => k.key_epoch(),
            (None, Some(s)) => s.key_epoch(),
            (None, None) => return Err(CtaiError::PolicyViolation),
        };

        if self.entries.contains_key(&epoch)
            || self.destroyed_tombstones.contains_key(&epoch)
            || self.quarantined_epochs.contains(&epoch)
        {
            self.emit(
                CryptoOperation::LifecycleTransition,
                epoch,
                self.epoch_state(epoch),
                false,
                0,
            );
            return Err(CtaiError::PolicyViolation);
        }

        let kem_key = match kem_seed {
            Some(seed) => Some(ExpandedDecapsulationKey::from_seed(seed)?),
            None => None,
        };
        let signing_key = match signing_seed {
            Some(seed) => Some(PreparedSigningKey::from_seed(seed)?),
            None => None,
        };

        self.entries.insert(
            epoch,
            KeySlot {
                kem_key,
                signing_key,
                state: KeyLifecycleState::ActiveLegacy,
            },
        );
        self.emit(
            CryptoOperation::LifecycleTransition,
            epoch,
            Some(KeyLifecycleState::ActiveLegacy),
            true,
            0,
        );
        Ok(epoch)
    }

    /// Promotes an existing `ActiveLegacy` (or already `Primary`) key epoch to `Primary`,
    /// atomically demoting any previous `Primary` epoch to `ActiveLegacy` for zero-downtime
    /// rotation.
    ///
    /// Rejects `Quarantined`, `ArchiveOnly`, `Destroyed`, or unknown epochs with
    /// [`CtaiError::PolicyViolation`], and enforces `min_seal_epoch` / `min_sign_epoch`.
    pub fn promote_primary(&mut self, epoch: u32) -> Result<(), CtaiError> {
        self.policy.validate()?;
        if self.destroyed_tombstones.contains_key(&epoch)
            || self.quarantined_epochs.contains(&epoch)
        {
            self.emit(
                CryptoOperation::LifecycleTransition,
                epoch,
                self.epoch_state(epoch),
                false,
                0,
            );
            return Err(CtaiError::PolicyViolation);
        }

        let Some(slot) = self.entries.get(&epoch) else {
            self.emit(CryptoOperation::LifecycleTransition, epoch, None, false, 0);
            return Err(CtaiError::PolicyViolation);
        };

        if !matches!(
            slot.state,
            KeyLifecycleState::ActiveLegacy | KeyLifecycleState::Primary
        ) {
            let st = slot.state;
            self.emit(
                CryptoOperation::LifecycleTransition,
                epoch,
                Some(st),
                false,
                0,
            );
            return Err(CtaiError::PolicyViolation);
        }

        let has_kem = slot.kem_key.is_some();
        let has_sig = slot.signing_key.is_some();

        if has_kem && epoch < self.policy.min_seal_epoch {
            let st = slot.state;
            self.emit(
                CryptoOperation::LifecycleTransition,
                epoch,
                Some(st),
                false,
                0,
            );
            return Err(CtaiError::KeyEpochExpired);
        }
        if has_sig && epoch < self.policy.min_sign_epoch {
            let st = slot.state;
            self.emit(
                CryptoOperation::LifecycleTransition,
                epoch,
                Some(st),
                false,
                0,
            );
            return Err(CtaiError::KeyEpochExpired);
        }

        let prev_kem = self.primary_kem_epoch;
        let prev_sig = self.primary_sig_epoch;
        if has_kem {
            self.primary_kem_epoch = Some(epoch);
        }
        if has_sig {
            self.primary_sig_epoch = Some(epoch);
        }

        if has_kem
            && let Some(old_kem) = prev_kem
            && old_kem != epoch
            && self.primary_sig_epoch != Some(old_kem)
            && let Some(prev_slot) = self.entries.get_mut(&old_kem)
            && prev_slot.state == KeyLifecycleState::Primary
        {
            prev_slot.state = KeyLifecycleState::ActiveLegacy;
        }
        if has_sig
            && let Some(old_sig) = prev_sig
            && old_sig != epoch
            && self.primary_kem_epoch != Some(old_sig)
            && let Some(prev_slot) = self.entries.get_mut(&old_sig)
            && prev_slot.state == KeyLifecycleState::Primary
        {
            prev_slot.state = KeyLifecycleState::ActiveLegacy;
        }

        if let Some(target_slot) = self.entries.get_mut(&epoch) {
            target_slot.state = KeyLifecycleState::Primary;
        }
        self.emit(
            CryptoOperation::LifecycleTransition,
            epoch,
            Some(KeyLifecycleState::Primary),
            true,
            0,
        );
        Ok(())
    }

    /// Transitions `epoch` to [`KeyLifecycleState::Quarantined`] (scream-test / incident block)
    /// and records `epoch` in the persistent quarantine tombstone set.
    ///
    /// If `epoch` was `Primary` (KEM and/or signing), clears the corresponding primary slot(s) so
    /// new operations fail closed until another key is promoted. Rejects unknown or destroyed
    /// epochs.
    pub fn quarantine_epoch(&mut self, epoch: u32) -> Result<(), CtaiError> {
        let Some(slot) = self.entries.get_mut(&epoch) else {
            self.emit(
                CryptoOperation::LifecycleTransition,
                epoch,
                self.epoch_state(epoch),
                false,
                0,
            );
            return Err(CtaiError::PolicyViolation);
        };
        slot.state = KeyLifecycleState::Quarantined;
        self.quarantined_epochs.insert(epoch);
        if self.primary_kem_epoch == Some(epoch) {
            self.primary_kem_epoch = None;
        }
        if self.primary_sig_epoch == Some(epoch) {
            self.primary_sig_epoch = None;
        }
        self.emit(
            CryptoOperation::LifecycleTransition,
            epoch,
            Some(KeyLifecycleState::Quarantined),
            true,
            0,
        );
        Ok(())
    }

    /// Transitions `epoch` to [`KeyLifecycleState::ArchiveOnly`] (rejected on hot path; readable
    /// only via [`Self::open_archive_authenticated`]).
    ///
    /// Strictly rejects [`KeyLifecycleState::Quarantined`], [`KeyLifecycleState::Destroyed`], and
    /// unknown epochs with [`CtaiError::PolicyViolation`].
    pub fn archive_epoch(&mut self, epoch: u32) -> Result<(), CtaiError> {
        if self.quarantined_epochs.contains(&epoch) {
            self.emit(
                CryptoOperation::LifecycleTransition,
                epoch,
                Some(KeyLifecycleState::Quarantined),
                false,
                0,
            );
            return Err(CtaiError::PolicyViolation);
        }
        let Some(slot) = self.entries.get_mut(&epoch) else {
            self.emit(
                CryptoOperation::LifecycleTransition,
                epoch,
                self.epoch_state(epoch),
                false,
                0,
            );
            return Err(CtaiError::PolicyViolation);
        };
        if slot.state == KeyLifecycleState::Quarantined {
            self.emit(
                CryptoOperation::LifecycleTransition,
                epoch,
                Some(KeyLifecycleState::Quarantined),
                false,
                0,
            );
            return Err(CtaiError::PolicyViolation);
        }
        slot.state = KeyLifecycleState::ArchiveOnly;
        if self.primary_kem_epoch == Some(epoch) {
            self.primary_kem_epoch = None;
        }
        if self.primary_sig_epoch == Some(epoch) {
            self.primary_sig_epoch = None;
        }
        self.emit(
            CryptoOperation::LifecycleTransition,
            epoch,
            Some(KeyLifecycleState::ArchiveOnly),
            true,
            0,
        );
        Ok(())
    }

    /// Permanently removes and zeroizes all private key material for `epoch`, leaving an
    /// irreversible [`DestroyedKeyTombstone`] carrying only public key digests.
    pub fn destroy_epoch(&mut self, epoch: u32) -> Result<(), CtaiError> {
        let Some(slot) = self.entries.remove(&epoch) else {
            self.emit(
                CryptoOperation::LifecycleTransition,
                epoch,
                self.epoch_state(epoch),
                false,
                0,
            );
            return Err(CtaiError::PolicyViolation);
        };
        let tombstone = DestroyedKeyTombstone {
            key_epoch: epoch,
            kem_pk_bundle_dig: slot
                .kem_key
                .as_ref()
                .map(|dk| *dk.encapsulation_key().pk_bundle_digest()),
            sig_pk_dig: slot
                .signing_key
                .as_ref()
                .map(|sk| *sk.verifying_key().sig_pk_digest()),
        };
        drop(slot);
        if self.primary_kem_epoch == Some(epoch) {
            self.primary_kem_epoch = None;
        }
        if self.primary_sig_epoch == Some(epoch) {
            self.primary_sig_epoch = None;
        }
        self.destroyed_tombstones.insert(epoch, tombstone);
        self.emit(
            CryptoOperation::LifecycleTransition,
            epoch,
            Some(KeyLifecycleState::Destroyed),
            true,
            0,
        );
        Ok(())
    }

    /// Seals an authenticated `0x01 = SingleRecip` object to `recipient_pk` signed by this
    /// keyring's unique `Primary` signing key.
    ///
    /// Enforces `recipient_pk.key_epoch() >= min_seal_epoch`, `primary_sig.key_epoch() >= min_sign_epoch`,
    /// and rejects any keyring without an active `Primary` signing key.
    pub fn seal_authenticated_to<R: CtaiRng>(
        &self,
        rng: &mut R,
        recipient_pk: &EncapsulationKey<S>,
        plaintext: &[u8],
        expected_ctx: &ExpectedContext,
    ) -> Result<Vec<u8>, CtaiError> {
        self.policy.validate()?;

        let Some(primary_epoch) = self.primary_sig_epoch else {
            self.emit(
                CryptoOperation::Seal,
                recipient_pk.key_epoch(),
                None,
                false,
                plaintext.len(),
            );
            return Err(CtaiError::PolicyViolation);
        };
        let Some(slot) = self.entries.get(&primary_epoch) else {
            self.emit(
                CryptoOperation::Seal,
                primary_epoch,
                None,
                false,
                plaintext.len(),
            );
            return Err(CtaiError::PolicyViolation);
        };
        if slot.state != KeyLifecycleState::Primary {
            self.emit(
                CryptoOperation::Seal,
                primary_epoch,
                Some(slot.state),
                false,
                plaintext.len(),
            );
            return Err(CtaiError::PolicyViolation);
        }
        let Some(ref signing_key) = slot.signing_key else {
            self.emit(
                CryptoOperation::Seal,
                primary_epoch,
                Some(slot.state),
                false,
                plaintext.len(),
            );
            return Err(CtaiError::PolicyViolation);
        };

        if recipient_pk.key_epoch() < self.policy.min_seal_epoch
            || signing_key.key_epoch() < self.policy.min_sign_epoch
        {
            self.emit(
                CryptoOperation::Seal,
                primary_epoch,
                Some(slot.state),
                false,
                plaintext.len(),
            );
            return Err(CtaiError::KeyEpochExpired);
        }

        // Individual seal/sign floors were strictly validated above; delegate with their minimum
        // so asymmetric floors (e.g., min_seal_epoch != min_sign_epoch) work seamlessly.
        let effective_policy = self
            .policy
            .base_policy
            .with_min_key_epoch(self.policy.min_seal_epoch.min(self.policy.min_sign_epoch));

        let res = seal_authenticated_object_prepared(
            rng,
            recipient_pk,
            signing_key,
            plaintext,
            expected_ctx,
            &effective_policy,
        );
        self.emit(
            CryptoOperation::Seal,
            primary_epoch,
            Some(slot.state),
            res.is_ok(),
            plaintext.len(),
        );
        res
    }

    /// Signs a `0x03 = Signed` container bound to `expected_ctx` using ONLY the `Primary`
    /// signing key (`>= min_sign_epoch`).
    pub fn sign_primary<R: CtaiRng>(
        &self,
        rng: &mut R,
        payload: &[u8],
        expected_ctx: &ExpectedContext,
        detached: bool,
    ) -> Result<Vec<u8>, CtaiError> {
        self.policy.validate()?;

        let Some(primary_epoch) = self.primary_sig_epoch else {
            self.emit(CryptoOperation::Sign, 0, None, false, payload.len());
            return Err(CtaiError::PolicyViolation);
        };
        let Some(slot) = self.entries.get(&primary_epoch) else {
            self.emit(
                CryptoOperation::Sign,
                primary_epoch,
                None,
                false,
                payload.len(),
            );
            return Err(CtaiError::PolicyViolation);
        };
        if slot.state != KeyLifecycleState::Primary {
            self.emit(
                CryptoOperation::Sign,
                primary_epoch,
                Some(slot.state),
                false,
                payload.len(),
            );
            return Err(CtaiError::PolicyViolation);
        }
        let Some(ref signing_key) = slot.signing_key else {
            self.emit(
                CryptoOperation::Sign,
                primary_epoch,
                Some(slot.state),
                false,
                payload.len(),
            );
            return Err(CtaiError::PolicyViolation);
        };

        if signing_key.key_epoch() < self.policy.min_sign_epoch {
            self.emit(
                CryptoOperation::Sign,
                primary_epoch,
                Some(slot.state),
                false,
                payload.len(),
            );
            return Err(CtaiError::KeyEpochExpired);
        }

        let aad = expected_ctx.to_canonical_aad()?;
        let sign_pol = self.policy.sign_policy();
        let res = sign_envelope_prepared(rng, signing_key, payload, &aad, detached, &sign_pol);
        self.emit(
            CryptoOperation::Sign,
            primary_epoch,
            Some(slot.state),
            res.is_ok(),
            payload.len(),
        );
        res
    }

    /// Verifies a `0x03 = Signed` container bound to `expected_ctx` against `min_verify_epoch`.
    pub fn verify_with_floor(
        &self,
        expected_sender_vk: &VerifyingKey<S>,
        wire: &[u8],
        detached_payload: Option<&[u8]>,
        expected_ctx: &ExpectedContext,
    ) -> Result<Vec<u8>, CtaiError> {
        self.policy.validate()?;
        let aad = expected_ctx.to_canonical_aad()?;
        let verify_pol = self.policy.verify_policy();
        let res = verify_signed_envelope(
            expected_sender_vk,
            wire,
            detached_payload,
            &aad,
            &verify_pol,
        );
        self.emit(
            CryptoOperation::Verify,
            expected_sender_vk.key_epoch(),
            None,
            res.is_ok(),
            wire.len(),
        );
        res
    }

    /// Routes an incoming `0x01 = SingleRecip` envelope via [`inspect_header_untrusted`] and opens
    /// it on the hot path against a mandatory `expected_sender_vk` and [`ExpectedContext`].
    ///
    /// - Accepts `Primary` and `ActiveLegacy` keys meeting `min_open_epoch` (and `min_verify_epoch`
    ///   for the sender).
    /// - Rejects `Quarantined` keys with [`CtaiError::PolicyViolation`] and emits quarantine-hit
    ///   telemetry.
    /// - Rejects `ArchiveOnly` keys on the hot path (callers MUST use
    ///   [`Self::open_archive_authenticated`] with an [`ArchiveReadCapability`]).
    /// - Rejects `Destroyed` tombstones and unknown epochs with [`CtaiError::PolicyViolation`].
    pub fn open_authenticated_routed(
        &self,
        expected_sender_vk: &VerifyingKey<S>,
        wire: &[u8],
        expected_ctx: &ExpectedContext,
    ) -> Result<Zeroizing<Vec<u8>>, CtaiError> {
        self.policy.validate()?;
        let hint = inspect_header_untrusted(wire)?;
        let epoch = hint.key_epoch();

        if hint.suite_id() != S::ID {
            self.emit(
                CryptoOperation::OpenHotPath,
                epoch,
                self.epoch_state(epoch),
                false,
                wire.len(),
            );
            return Err(CtaiError::PolicyViolation);
        }

        if self.destroyed_tombstones.contains_key(&epoch) {
            self.emit(
                CryptoOperation::OpenHotPath,
                epoch,
                Some(KeyLifecycleState::Destroyed),
                false,
                wire.len(),
            );
            return Err(CtaiError::PolicyViolation);
        }

        if self.quarantined_epochs.contains(&epoch) {
            self.emit(
                CryptoOperation::OpenHotPath,
                epoch,
                Some(KeyLifecycleState::Quarantined),
                false,
                wire.len(),
            );
            return Err(CtaiError::PolicyViolation);
        }

        let Some(slot) = self.entries.get(&epoch) else {
            self.emit(CryptoOperation::OpenHotPath, epoch, None, false, wire.len());
            return Err(CtaiError::PolicyViolation);
        };

        if !matches!(
            slot.state,
            KeyLifecycleState::Primary | KeyLifecycleState::ActiveLegacy
        ) {
            self.emit(
                CryptoOperation::OpenHotPath,
                epoch,
                Some(slot.state),
                false,
                wire.len(),
            );
            return Err(CtaiError::PolicyViolation);
        }

        let Some(ref dk) = slot.kem_key else {
            self.emit(
                CryptoOperation::OpenHotPath,
                epoch,
                Some(slot.state),
                false,
                wire.len(),
            );
            return Err(CtaiError::PolicyViolation);
        };

        if epoch < self.policy.min_open_epoch
            || expected_sender_vk.key_epoch() < self.policy.min_verify_epoch
        {
            self.emit(
                CryptoOperation::OpenHotPath,
                epoch,
                Some(slot.state),
                false,
                wire.len(),
            );
            return Err(CtaiError::KeyEpochExpired);
        }

        let effective_policy = self
            .policy
            .base_policy
            .with_min_key_epoch(self.policy.min_open_epoch.min(self.policy.min_verify_epoch));

        let res = open_authenticated_object_expanded(
            dk,
            expected_sender_vk,
            wire,
            expected_ctx,
            &effective_policy,
        );
        self.emit(
            CryptoOperation::OpenHotPath,
            epoch,
            Some(slot.state),
            res.is_ok(),
            res.as_ref().map_or(wire.len(), |pt| pt.len()),
        );
        res
    }

    /// Capability-gated historical archive open permitting `ArchiveOnly` (as well as active)
    /// epochs down to `policy.archive_open_floor`.
    ///
    /// Strictly rejects `Quarantined` and `Destroyed` epochs even when an [`ArchiveReadCapability`]
    /// is presented, and fails closed if `policy.archive_open_floor` is `None`.
    pub fn open_archive_authenticated(
        &self,
        _archive_cap: &ArchiveReadCapability,
        expected_sender_vk: &VerifyingKey<S>,
        wire: &[u8],
        expected_ctx: &ExpectedContext,
    ) -> Result<Zeroizing<Vec<u8>>, CtaiError> {
        self.policy.validate()?;
        let hint = inspect_header_untrusted(wire)?;
        let epoch = hint.key_epoch();

        let Some(archive_floor) = self.policy.archive_open_floor else {
            self.emit(
                CryptoOperation::OpenArchive,
                epoch,
                self.epoch_state(epoch),
                false,
                wire.len(),
            );
            return Err(CtaiError::PolicyViolation);
        };

        if hint.suite_id() != S::ID {
            self.emit(
                CryptoOperation::OpenArchive,
                epoch,
                self.epoch_state(epoch),
                false,
                wire.len(),
            );
            return Err(CtaiError::PolicyViolation);
        }

        if self.destroyed_tombstones.contains_key(&epoch) {
            self.emit(
                CryptoOperation::OpenArchive,
                epoch,
                Some(KeyLifecycleState::Destroyed),
                false,
                wire.len(),
            );
            return Err(CtaiError::PolicyViolation);
        }

        if self.quarantined_epochs.contains(&epoch) {
            self.emit(
                CryptoOperation::OpenArchive,
                epoch,
                Some(KeyLifecycleState::Quarantined),
                false,
                wire.len(),
            );
            return Err(CtaiError::PolicyViolation);
        }

        let Some(slot) = self.entries.get(&epoch) else {
            self.emit(CryptoOperation::OpenArchive, epoch, None, false, wire.len());
            return Err(CtaiError::PolicyViolation);
        };

        if matches!(
            slot.state,
            KeyLifecycleState::Quarantined | KeyLifecycleState::Destroyed
        ) {
            self.emit(
                CryptoOperation::OpenArchive,
                epoch,
                Some(slot.state),
                false,
                wire.len(),
            );
            return Err(CtaiError::PolicyViolation);
        }

        let Some(ref dk) = slot.kem_key else {
            self.emit(
                CryptoOperation::OpenArchive,
                epoch,
                Some(slot.state),
                false,
                wire.len(),
            );
            return Err(CtaiError::PolicyViolation);
        };

        if epoch < archive_floor || expected_sender_vk.key_epoch() < self.policy.min_verify_epoch {
            self.emit(
                CryptoOperation::OpenArchive,
                epoch,
                Some(slot.state),
                false,
                wire.len(),
            );
            return Err(CtaiError::KeyEpochExpired);
        }

        let effective_policy = self
            .policy
            .base_policy
            .with_min_key_epoch(archive_floor.min(self.policy.min_verify_epoch));

        let res = open_authenticated_object_expanded(
            dk,
            expected_sender_vk,
            wire,
            expected_ctx,
            &effective_policy,
        );
        self.emit(
            CryptoOperation::OpenArchive,
            epoch,
            Some(slot.state),
            res.is_ok(),
            res.as_ref().map_or(wire.len(), |pt| pt.len()),
        );
        res
    }
}

#[cfg(test)]
mod tests {
    use ctai_primitives::CtaiInteropXWing;
    use ctai_primitives::drbg::{CtaiDrbg, EntropySource};

    use super::*;
    use crate::context::RequiredContextSchema;

    struct TestEntropy(u8);
    impl EntropySource for TestEntropy {
        fn fill_entropy(&mut self, dest: &mut [u8]) -> Result<(), CtaiError> {
            for b in dest.iter_mut() {
                *b = self.0;
                self.0 = self.0.wrapping_add(19).wrapping_add(1);
            }
            Ok(())
        }
    }

    #[test]
    fn archive_epoch_rejects_quarantined_epoch() -> Result<(), CtaiError> {
        let base = MinimumPolicy::production_v1_compact(1);
        let pol = LifecyclePolicy::new(1, 1, 1, 1, Some(1), base)?;
        let mut ring = CtqcKeyring::<CtaiInteropXWing>::new(pol)?;

        let kem = DecapsulationSeed::<CtaiInteropXWing>::from_seed([0x11u8; 64], 1);
        let sig = SigningSeed::<CtaiInteropXWing>::from_seed([0x22u8; 64], 1);
        ring.add_legacy_key(Some(&kem), Some(&sig))?;
        ring.quarantine_epoch(1)?;

        assert_eq!(ring.archive_epoch(1), Err(CtaiError::PolicyViolation));
        assert_eq!(ring.epoch_state(1), Some(KeyLifecycleState::Quarantined));
        Ok(())
    }

    #[test]
    fn quarantined_epoch_hides_public_keys_from_accessors() -> Result<(), CtaiError> {
        let base = MinimumPolicy::production_v1_compact(1);
        let pol = LifecyclePolicy::new(1, 1, 1, 1, Some(1), base)?;
        let mut ring = CtqcKeyring::<CtaiInteropXWing>::new(pol)?;

        let kem = DecapsulationSeed::<CtaiInteropXWing>::from_seed([0x31u8; 64], 1);
        let sig = SigningSeed::<CtaiInteropXWing>::from_seed([0x32u8; 64], 1);
        ring.add_legacy_key(Some(&kem), Some(&sig))?;
        assert!(ring.encapsulation_key(1).is_some());
        assert!(ring.verifying_key(1).is_some());

        ring.quarantine_epoch(1)?;
        assert!(ring.encapsulation_key(1).is_none());
        assert!(ring.verifying_key(1).is_none());
        Ok(())
    }

    #[test]
    fn independent_primary_kem_and_signing_epochs_coexist() -> Result<(), CtaiError> {
        let mut rng = CtaiDrbg::new_from_entropy(TestEntropy(5))?;
        let base = MinimumPolicy::production_v1_compact(1);
        let pol = LifecyclePolicy::new(2, 1, 3, 1, None, base)?;
        let mut ring = CtqcKeyring::<CtaiInteropXWing>::new(pol)?;

        let kem_e2 = DecapsulationSeed::<CtaiInteropXWing>::from_seed([0x41u8; 64], 2);
        let sig_e3 = SigningSeed::<CtaiInteropXWing>::from_seed([0x42u8; 64], 3);
        ring.add_legacy_key(Some(&kem_e2), None)?;
        ring.add_legacy_key(None, Some(&sig_e3))?;

        ring.promote_primary(2)?;
        ring.promote_primary(3)?;

        // Epoch 2 (KEM-only) and Epoch 3 (Sig-only) both remain Primary simultaneously
        assert_eq!(ring.primary_kem_epoch(), Some(2));
        assert_eq!(ring.primary_sig_epoch(), Some(3));
        assert_eq!(ring.epoch_state(2), Some(KeyLifecycleState::Primary));
        assert_eq!(ring.epoch_state(3), Some(KeyLifecycleState::Primary));

        let ek2 = ring
            .encapsulation_key(2)
            .ok_or(CtaiError::PolicyViolation)?
            .clone();
        let vk3 = ring
            .verifying_key(3)
            .ok_or(CtaiError::PolicyViolation)?
            .clone();

        let schema = RequiredContextSchema::new(1, &["purpose"], false);
        let ctx = ExpectedContext::builder(&schema)
            .set("purpose", b"decoupled-epochs")
            .build()?;

        let wire = ring.seal_authenticated_to(&mut rng, &ek2, b"payload", &ctx)?;
        let opened = ring.open_authenticated_routed(&vk3, &wire, &ctx)?;
        assert_eq!(opened.as_slice(), b"payload");
        Ok(())
    }
}
