//! Comprehensive misuse-resistance integration test suite for `ctai-envelope`.
//!
//! Covers:
//! - Pillar A: `CTAI-CTX-v1` canonical required context & untrusted header routing hints
//! - Pillar B: Distinct authenticated vs. anonymous object APIs & non-repudiation receipts
//! - Pillar C: 4-floor split key-lifecycle (`CtqcKeyring`) & zero-leakage telemetry
//! - Pillar D: Durable transactional replay prevention (`DurableFileReplayStore`)
//! - Pillar E: Linear `VerifiedStreamReceipt` & atomic complete-stream sinks

use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use ctai_combiners::{
    ExpandedDecapsulationKey, PreparedSigningKey, keygen_from_seed, sig_keygen_from_seed,
};
use ctai_envelope::{
    AtomicFileSink, AtomicStreamOpener, BoundedMemorySink, CryptoAuditEvent, CryptoOperation,
    CtqcKeyring, DurableFileReplayStore, EnvelopeSuite, EnvelopeType, ExpectedContext,
    KeyLifecycleState, LifecyclePolicy, RecipientMode, ReplayStoreError, RequiredContextSchema,
    StagedSink, SteNonRepudiationReceipt, StreamOpener, StreamSealer, TelemetryObserver,
    TransactionalReplayStore, compute_replay_id, inspect_header_untrusted, open_anonymous_object,
    open_anonymous_object_expanded, open_authenticated_object, open_authenticated_object_expanded,
    open_authenticated_object_expanded_once, open_authenticated_object_expanded_with_receipt,
    open_authenticated_object_once, open_authenticated_object_with_receipt, open_envelope,
    seal_anonymous_object, seal_authenticated_object, seal_authenticated_object_prepared,
    seal_envelope, seal_multi_recipient, sign_envelope, verify_ste_receipt,
};
use ctai_primitives::drbg::{CtaiDrbg, EntropySource};
use ctai_primitives::{
    ArchiveReadCapability, CtaiError, CtaiInteropXWing, CtaiSovereignMaxFrodo, DecapsulationSeed,
    MinimumPolicy, SigningSeed, SuiteId,
};

struct DetEntropy(u8);

impl EntropySource for DetEntropy {
    fn fill_entropy(&mut self, dest: &mut [u8]) -> Result<(), CtaiError> {
        for (i, b) in dest.iter_mut().enumerate() {
            *b = self.0.wrapping_add(i as u8).wrapping_mul(37);
        }
        self.0 = self.0.wrapping_add(13);
        Ok(())
    }
}

fn test_rng(seed: u8) -> Result<CtaiDrbg<DetEntropy>, CtaiError> {
    CtaiDrbg::new_from_entropy(DetEntropy(seed))
}

fn standard_object_ctx(tenant: &[u8]) -> Result<ExpectedContext, CtaiError> {
    let schema = RequiredContextSchema::standard_object_v1();
    ExpectedContext::builder(&schema)
        .set("tenant", tenant)
        .set("application", b"billing-service")
        .set("purpose", b"invoice-storage")
        .set("record_type", b"ledger-entry")
        .set("object_id", b"obj-2026-0001")
        .set("policy_version", b"2026.1")
        .build()
}

// ============================================================================
// Pillar A: CTAI-CTX-v1 Canonical Required Context & Untrusted Header Typing
// ============================================================================

#[test]
fn pillar_a_missing_or_empty_required_key_is_rejected() {
    let schema = RequiredContextSchema::standard_object_v1();

    // Missing `policy_version`
    let missing = ExpectedContext::builder(&schema)
        .set("tenant", b"acme")
        .set("application", b"billing-service")
        .set("purpose", b"invoice-storage")
        .set("record_type", b"ledger-entry")
        .set("object_id", b"obj-1")
        .build();
    assert_eq!(missing, Err(CtaiError::PolicyViolation));

    // Empty `tenant` value
    let empty_val = ExpectedContext::builder(&schema)
        .set("tenant", b"")
        .set("application", b"billing-service")
        .set("purpose", b"invoice-storage")
        .set("record_type", b"ledger-entry")
        .set("object_id", b"obj-1")
        .set("policy_version", b"1")
        .build();
    assert_eq!(empty_val, Err(CtaiError::PolicyViolation));

    // RPC schema requires `message_id`, `expires_at_unix`, and expiry bounds
    let rpc_schema = RequiredContextSchema::standard_rpc_v1();
    let missing_expiry = ExpectedContext::builder(&rpc_schema)
        .set("tenant", b"acme")
        .set("application", b"orders-rpc")
        .set("purpose", b"rpc-command")
        .set("record_type", b"rpc-frame")
        .set("object_id", b"req-9")
        .set("policy_version", b"1")
        .set("message_id", b"msg-001")
        .build();
    assert_eq!(missing_expiry, Err(CtaiError::PolicyViolation));
}

#[test]
fn pillar_a_canonical_tlv_is_order_independent_and_rejects_tenant_swap() -> Result<(), CtaiError> {
    let schema = RequiredContextSchema::standard_object_v1();

    let ctx_a = ExpectedContext::builder(&schema)
        .set("tenant", b"tenant-alpha")
        .set("application", b"vault")
        .set("purpose", b"backup")
        .set("record_type", b"snapshot")
        .set("object_id", b"snap-42")
        .set("policy_version", b"v1")
        .set("region", b"eu-central-1")
        .build()?;

    let ctx_b = ExpectedContext::builder(&schema)
        .set("region", b"eu-central-1")
        .set("policy_version", b"v1")
        .set("object_id", b"snap-42")
        .set("record_type", b"snapshot")
        .set("purpose", b"backup")
        .set("application", b"vault")
        .set("tenant", b"tenant-alpha")
        .build()?;

    let aad_a = ctx_a.to_canonical_aad()?;
    let aad_b = ctx_b.to_canonical_aad()?;
    assert_eq!(aad_a, aad_b);
    assert!(aad_a.starts_with(b"CTAI-CTX-v1\0"));

    // Tenant swap causes AEAD AuthenticationFailed with zero wire-format change
    let mut rng = test_rng(11)?;
    let exp = ctai_primitives::ExperimentalSuiteAccess::acknowledge_non_v1_profile();
    let policy = MinimumPolicy::interop_xwing(1, &exp);
    let recip_sk = DecapsulationSeed::<CtaiInteropXWing>::from_seed([0x11; 64], 3);
    let recip_ek = keygen_from_seed(&recip_sk)?;

    let env = seal_envelope(&mut rng, &recip_ek, None, b"sensitive-row", &aad_a, &policy)?;
    let opened = open_envelope(&recip_sk, None, &env, &aad_b, &policy)?;
    assert_eq!(opened.as_slice(), b"sensitive-row");

    let wrong_tenant_ctx = standard_object_ctx(b"tenant-beta")?;
    let wrong_aad = wrong_tenant_ctx.to_canonical_aad()?;
    assert_eq!(
        open_envelope(&recip_sk, None, &env, &wrong_aad, &policy),
        Err(CtaiError::AuthenticationFailed)
    );

    Ok(())
}

#[test]
fn pillar_a_time_bounds_and_untrusted_header_hint_routing() -> Result<(), CtaiError> {
    let rpc_schema = RequiredContextSchema::standard_rpc_v1();
    let ctx = ExpectedContext::builder(&rpc_schema)
        .set("tenant", b"acme")
        .set("application", b"payments")
        .set("purpose", b"transfer")
        .set("record_type", b"rpc")
        .set("object_id", b"tx-77")
        .set("policy_version", b"1")
        .set("message_id", b"msg-77")
        .not_before_unix_s(1_000)
        .expires_at_unix_s(2_000)
        .build()?;

    // Valid inside [not_before - skew, expires_at + skew]
    assert_eq!(ctx.check_time_bounds(1_500, 30), Ok(()));
    assert_eq!(ctx.check_time_bounds(970, 30), Ok(()));
    assert_eq!(ctx.check_time_bounds(2_030, 30), Ok(()));

    // Rejected outside bounds or with negative clock skew
    assert_eq!(
        ctx.check_time_bounds(969, 30),
        Err(CtaiError::PolicyViolation)
    );
    assert_eq!(
        ctx.check_time_bounds(2_031, 30),
        Err(CtaiError::PolicyViolation)
    );
    assert_eq!(
        ctx.check_time_bounds(1_500, -1),
        Err(CtaiError::PolicyViolation)
    );

    // UntrustedHeaderHint extracts routing metadata without needing suite generics
    fn inspect_for<S: EnvelopeSuite>(policy: MinimumPolicy) -> Result<(), CtaiError> {
        let mut rng = test_rng(19)?;
        let recip_sk = DecapsulationSeed::<S>::from_seed([0x21; 64], 7);
        let recip_ek = keygen_from_seed(&recip_sk)?;
        let ctx = standard_object_ctx(b"acme")?;
        let env = seal_envelope(
            &mut rng,
            &recip_ek,
            None,
            b"routed-payload",
            &ctx.to_canonical_aad()?,
            &policy,
        )?;
        let hint = inspect_header_untrusted(&env)?;
        assert_eq!(hint.suite_id(), S::ID);
        assert_eq!(hint.envelope_type(), EnvelopeType::SingleRecip);
        assert_eq!(hint.key_epoch(), 7);
        assert!(!hint.has_attached_signature_flag());
        Ok(())
    }

    let exp = ctai_primitives::ExperimentalSuiteAccess::acknowledge_non_v1_profile();
    inspect_for::<CtaiInteropXWing>(MinimumPolicy::interop_xwing(1, &exp))?;
    assert_eq!(
        inspect_header_untrusted(b"BAD!"),
        Err(CtaiError::MalformedHeader)
    );
    assert_eq!(SuiteId::CtaiInteropXWing, SuiteId::CtaiInteropXWing);
    Ok(())
}

// ============================================================================
// Pillar B: Distinct Authenticated vs. Anonymous Object API + Receipts
// ============================================================================

#[test]
fn pillar_b_authenticated_and_anonymous_object_apis_are_mutually_exclusive() -> Result<(), CtaiError>
{
    let mut rng = test_rng(23)?;
    let policy = MinimumPolicy::production_v1_compact(1);
    let recip_sk = DecapsulationSeed::<CtaiInteropXWing>::from_seed([0x31; 64], 2);
    let recip_ek = keygen_from_seed(&recip_sk)?;
    let recip_dk = ExpandedDecapsulationKey::from_seed(&recip_sk)?;
    let sender_sk = SigningSeed::<CtaiInteropXWing>::from_seed([0x32; 64], 2);
    let sender_vk = sig_keygen_from_seed(&sender_sk)?;
    let sender_prep = PreparedSigningKey::from_seed(&sender_sk)?;

    let ctx = standard_object_ctx(b"acme-corp")?;
    let pt = b"signed-business-contract";

    // Authenticated seal + open (both seed and prepared/expanded paths)
    // Note: policy.require_sender_signature is FALSE, yet authenticated API enforces it unconditionally!
    assert!(!policy.require_sender_signature);
    let auth_env = seal_authenticated_object(&mut rng, &recip_ek, &sender_sk, pt, &ctx, &policy)?;
    let auth_env_prep =
        seal_authenticated_object_prepared(&mut rng, &recip_ek, &sender_prep, pt, &ctx, &policy)?;

    let opened_1 = open_authenticated_object(&recip_sk, &sender_vk, &auth_env, &ctx, &policy)?;
    let opened_2 =
        open_authenticated_object_expanded(&recip_dk, &sender_vk, &auth_env_prep, &ctx, &policy)?;
    assert_eq!(opened_1.as_slice(), pt.as_slice());
    assert_eq!(opened_2.as_slice(), pt.as_slice());

    // Anonymous seal + open (both seed and expanded paths)
    let anon_env = seal_anonymous_object(&mut rng, &recip_ek, pt, &ctx, &policy)?;
    let anon_opened_1 = open_anonymous_object(&recip_sk, &anon_env, &ctx, &policy)?;
    let anon_opened_2 = open_anonymous_object_expanded(&recip_dk, &anon_env, &ctx, &policy)?;
    assert_eq!(anon_opened_1.as_slice(), pt.as_slice());
    assert_eq!(anon_opened_2.as_slice(), pt.as_slice());

    // Cross-mode misuse MUST fail closed with PolicyViolation!
    // 1. Unsigned (anonymous) envelope rejected by open_authenticated_object
    assert_eq!(
        open_authenticated_object(&recip_sk, &sender_vk, &anon_env, &ctx, &policy),
        Err(CtaiError::PolicyViolation)
    );
    assert_eq!(
        open_authenticated_object_expanded(&recip_dk, &sender_vk, &anon_env, &ctx, &policy),
        Err(CtaiError::PolicyViolation)
    );
    // 2. Signed (authenticated) envelope rejected by open_anonymous_object
    assert_eq!(
        open_anonymous_object(&recip_sk, &auth_env, &ctx, &policy),
        Err(CtaiError::PolicyViolation)
    );
    assert_eq!(
        open_anonymous_object_expanded(&recip_dk, &auth_env, &ctx, &policy),
        Err(CtaiError::PolicyViolation)
    );
    // 3. Policy requiring sender signature rejected by anonymous API
    let strict_sig_policy = policy.with_require_sender_signature(true);
    assert_eq!(
        seal_anonymous_object(&mut rng, &recip_ek, pt, &ctx, &strict_sig_policy),
        Err(CtaiError::PolicyViolation)
    );

    Ok(())
}

#[test]
fn pillar_b_non_repudiation_receipt_third_party_verification_and_tamper_rejection()
-> Result<(), CtaiError> {
    fn exercise<S: EnvelopeSuite>(policy: MinimumPolicy, seed_tag: u8) -> Result<(), CtaiError> {
        let mut rng = test_rng(seed_tag)?;
        let recip_sk = DecapsulationSeed::<S>::from_seed([seed_tag; 64], 4);
        let recip_ek = keygen_from_seed(&recip_sk)?;
        let recip_dk = ExpandedDecapsulationKey::from_seed(&recip_sk)?;
        let sender_sk = SigningSeed::<S>::from_seed([seed_tag.wrapping_add(1); 64], 4);
        let sender_vk = sig_keygen_from_seed(&sender_sk)?;
        let other_sender_sk = SigningSeed::<S>::from_seed([seed_tag.wrapping_add(2); 64], 4);
        let other_sender_vk = sig_keygen_from_seed(&other_sender_sk)?;

        let ctx = standard_object_ctx(b"bank-eu")?;
        let plaintext = b"wire-transfer-authorization-100000";

        let env =
            seal_authenticated_object(&mut rng, &recip_ek, &sender_sk, plaintext, &ctx, &policy)?;

        // Recipient opens and extracts self-contained Malone-Lee non-repudiation receipt
        let (pt1, receipt_1) =
            open_authenticated_object_with_receipt(&recip_sk, &sender_vk, &env, &ctx, &policy)?;
        let (pt2, receipt_2) = open_authenticated_object_expanded_with_receipt(
            &recip_dk, &sender_vk, &env, &ctx, &policy,
        )?;
        assert_eq!(pt1.as_slice(), plaintext.as_slice());
        assert_eq!(pt2.as_slice(), plaintext.as_slice());
        assert_eq!(receipt_1, receipt_2);
        assert_eq!(receipt_1.suite_id(), S::ID);
        assert_eq!(receipt_1.sender_epoch(), 4);
        assert_eq!(receipt_1.sender_vk_digest(), sender_vk.sig_pk_digest());
        assert_eq!(receipt_1.recipient_pk_digest(), recip_ek.pk_bundle_digest());

        // Serialize and deserialize receipt (sent to third-party judge with NO recipient secret key!)
        let wire_rcpt = receipt_1.to_bytes()?;
        let parsed_rcpt = SteNonRepudiationReceipt::<S>::from_bytes(&wire_rcpt)?;
        assert_eq!(parsed_rcpt, receipt_1);

        // Third-party judge verifies using ONLY public sender_vk and expected recipient_ek
        assert_eq!(
            verify_ste_receipt(
                &parsed_rcpt,
                &sender_vk,
                &recip_ek,
                plaintext,
                &ctx,
                &policy
            ),
            Ok(())
        );

        // Tampered plaintext MUST fail verification
        assert_eq!(
            verify_ste_receipt(
                &parsed_rcpt,
                &sender_vk,
                &recip_ek,
                b"wire-transfer-authorization-999999",
                &ctx,
                &policy,
            ),
            Err(CtaiError::AuthenticationFailed)
        );

        // Tampered context MUST fail verification
        let wrong_ctx = standard_object_ctx(b"bank-us")?;
        assert_eq!(
            verify_ste_receipt(
                &parsed_rcpt,
                &sender_vk,
                &recip_ek,
                plaintext,
                &wrong_ctx,
                &policy
            ),
            Err(CtaiError::AuthenticationFailed)
        );

        // Wrong sender verifying key MUST fail verification
        assert_eq!(
            verify_ste_receipt(
                &parsed_rcpt,
                &other_sender_vk,
                &recip_ek,
                plaintext,
                &ctx,
                &policy
            ),
            Err(CtaiError::AuthenticationFailed)
        );

        // Tampered signature byte in serialized receipt MUST fail verification
        let mut tampered_wire = wire_rcpt.clone();
        if let Some(last) = tampered_wire.last_mut() {
            *last ^= 0x01;
        }
        let tampered_rcpt = SteNonRepudiationReceipt::<S>::from_bytes(&tampered_wire)?;
        assert_eq!(
            verify_ste_receipt(
                &tampered_rcpt,
                &sender_vk,
                &recip_ek,
                plaintext,
                &ctx,
                &policy
            ),
            Err(CtaiError::AuthenticationFailed)
        );

        // Trailing garbage on receipt bytes rejected with MalformedHeader
        let mut trailing_wire = wire_rcpt;
        trailing_wire.push(0xAA);
        assert_eq!(
            SteNonRepudiationReceipt::<S>::from_bytes(&trailing_wire),
            Err(CtaiError::MalformedHeader)
        );

        Ok(())
    }

    exercise::<CtaiInteropXWing>(MinimumPolicy::production_v1_compact(1), 41)?;
    exercise::<CtaiSovereignMaxFrodo>(MinimumPolicy::production_v1_sovereign(1), 45)?;
    Ok(())
}

// ============================================================================
// Pillar C: 4-Floor Split Key-Lifecycle (`CtqcKeyring<S>`) & Telemetry
// ============================================================================

#[derive(Default)]
struct RecordingObserver {
    events: Mutex<Vec<CryptoAuditEvent>>,
}

impl RecordingObserver {
    fn snapshot(&self) -> Vec<CryptoAuditEvent> {
        self.events
            .lock()
            .map(|guard| guard.clone())
            .unwrap_or_default()
    }
}

impl TelemetryObserver for RecordingObserver {
    fn record(&self, event: &CryptoAuditEvent) {
        if let Ok(mut guard) = self.events.lock() {
            guard.push(*event);
        }
    }
}

#[test]
fn pillar_c_lifecycle_policy_validates_four_floor_ordering() {
    let base = MinimumPolicy::production_v1_compact(1);

    // Valid 4-floor policy: open(1) <= seal(2), verify(1) <= sign(2), archive(1) <= open(1)
    assert!(LifecyclePolicy::new(2, 1, 2, 1, Some(1), base).is_ok());

    // Invalid: min_open_epoch > min_seal_epoch
    assert_eq!(
        LifecyclePolicy::new(1, 2, 2, 1, None, base),
        Err(CtaiError::PolicyViolation)
    );
    // Invalid: min_verify_epoch > min_sign_epoch
    assert_eq!(
        LifecyclePolicy::new(2, 1, 1, 2, None, base),
        Err(CtaiError::PolicyViolation)
    );
    // Invalid: archive_open_floor > min_open_epoch
    assert_eq!(
        LifecyclePolicy::new(3, 2, 3, 2, Some(3), base),
        Err(CtaiError::PolicyViolation)
    );
}

#[test]
fn pillar_c_keyring_rotation_quarantine_archive_destruction_and_zero_leak_telemetry()
-> Result<(), CtaiError> {
    let mut rng = test_rng(55)?;
    let base = MinimumPolicy::production_v1_compact(1);
    let observer = Arc::new(RecordingObserver::default());

    let policy_v1 = LifecyclePolicy::new(1, 1, 1, 1, Some(1), base)?;
    let mut ring = CtqcKeyring::<CtaiInteropXWing>::new(policy_v1)?
        .with_observer(Box::new(Arc::clone(&observer)));

    let kem_e1 = DecapsulationSeed::<CtaiInteropXWing>::from_seed([0xA1; 64], 1);
    let sig_e1 = SigningSeed::<CtaiInteropXWing>::from_seed([0xB1; 64], 1);
    let ek_e1 = keygen_from_seed(&kem_e1)?;
    let vk_e1 = sig_keygen_from_seed(&sig_e1)?;

    let kem_e2 = DecapsulationSeed::<CtaiInteropXWing>::from_seed([0xA2; 64], 2);
    let sig_e2 = SigningSeed::<CtaiInteropXWing>::from_seed([0xB2; 64], 2);
    let ek_e2 = keygen_from_seed(&kem_e2)?;
    let vk_e2 = sig_keygen_from_seed(&sig_e2)?;

    // Staging epoch 1 as ActiveLegacy cannot seal/sign until promoted to Primary
    ring.add_legacy_key(Some(&kem_e1), Some(&sig_e1))?;
    let ctx = standard_object_ctx(b"enterprise-tenant-01")?;
    let secret_payload = b"CONFIDENTIAL_TOP_SECRET_PAYLOAD_9911";
    assert_eq!(
        ring.seal_authenticated_to(&mut rng, &ek_e1, secret_payload, &ctx),
        Err(CtaiError::PolicyViolation)
    );
    assert_eq!(
        ring.sign_primary(&mut rng, secret_payload, &ctx, false),
        Err(CtaiError::PolicyViolation)
    );

    // Promote epoch 1 to Primary
    ring.promote_primary(1)?;
    assert_eq!(ring.primary_epoch(), Some(1));
    assert_eq!(ring.epoch_state(1), Some(KeyLifecycleState::Primary));

    // Seal epoch-1 object & sign epoch-1 container
    let env_e1 = ring.seal_authenticated_to(&mut rng, &ek_e1, secret_payload, &ctx)?;
    let signed_e1 = ring.sign_primary(&mut rng, secret_payload, &ctx, false)?;
    assert_eq!(inspect_header_untrusted(&env_e1)?.key_epoch(), 1);
    assert_eq!(inspect_header_untrusted(&signed_e1)?.key_epoch(), 1);

    // Zero-downtime rotation: stage epoch 2, promote to Primary -> epoch 1 demotes to ActiveLegacy
    ring.add_legacy_key(Some(&kem_e2), Some(&sig_e2))?;
    ring.promote_primary(2)?;
    assert_eq!(ring.primary_epoch(), Some(2));
    assert_eq!(ring.epoch_state(2), Some(KeyLifecycleState::Primary));
    assert_eq!(ring.epoch_state(1), Some(KeyLifecycleState::ActiveLegacy));

    // Raise seal/sign floors to 2 while keeping open/verify floors at 1
    ring.update_policy(LifecyclePolicy::new(2, 1, 2, 1, Some(1), base)?)?;

    // Sealing to retired epoch 1 recipient key MUST fail KeyEpochExpired
    assert_eq!(
        ring.seal_authenticated_to(&mut rng, &ek_e1, secret_payload, &ctx),
        Err(CtaiError::KeyEpochExpired)
    );

    // Sealing to epoch 2 succeeds and uses Primary epoch 2 signing key
    let env_e2 = ring.seal_authenticated_to(&mut rng, &ek_e2, secret_payload, &ctx)?;
    assert_eq!(inspect_header_untrusted(&env_e2)?.key_epoch(), 2);

    // Hot-path routed open accepts BOTH Primary (epoch 2) and ActiveLegacy (epoch 1)
    let pt_e2 = ring.open_authenticated_routed(&vk_e2, &env_e2, &ctx)?;
    let pt_e1 = ring.open_authenticated_routed(&vk_e1, &env_e1, &ctx)?;
    assert_eq!(pt_e2.as_slice(), secret_payload.as_slice());
    assert_eq!(pt_e1.as_slice(), secret_payload.as_slice());

    let archive_cap = ArchiveReadCapability::acknowledge_historical_archive_read();

    // Transition ActiveLegacy epoch 1 -> ArchiveOnly and raise hot-path min_open_epoch to 2 (archive floor stays 1)
    ring.archive_epoch(1)?;
    ring.update_policy(LifecyclePolicy::new(2, 2, 2, 1, Some(1), base)?)?;
    assert_eq!(ring.epoch_state(1), Some(KeyLifecycleState::ArchiveOnly));

    // Hot path REJECTS ArchiveOnly
    assert_eq!(
        ring.open_authenticated_routed(&vk_e1, &env_e1, &ctx),
        Err(CtaiError::PolicyViolation)
    );
    // Explicit archive capability SUCCEEDS
    let pt_archived = ring.open_archive_authenticated(&archive_cap, &vk_e1, &env_e1, &ctx)?;
    assert_eq!(pt_archived.as_slice(), secret_payload.as_slice());

    // Quarantine scream-test on epoch 1: MUST reject hot-path AND archive reads, hide public keys,
    // reject transitioning back to ArchiveOnly, AND emit quarantine-hit telemetry!
    ring.quarantine_epoch(1)?;
    assert_eq!(ring.epoch_state(1), Some(KeyLifecycleState::Quarantined));
    assert!(ring.encapsulation_key(1).is_none());
    assert!(ring.verifying_key(1).is_none());
    assert_eq!(ring.archive_epoch(1), Err(CtaiError::PolicyViolation));
    assert_eq!(
        ring.open_authenticated_routed(&vk_e1, &env_e1, &ctx),
        Err(CtaiError::PolicyViolation)
    );
    assert_eq!(
        ring.open_archive_authenticated(&archive_cap, &vk_e1, &env_e1, &ctx),
        Err(CtaiError::PolicyViolation)
    );
    let events_after_quarantine = observer.snapshot();
    assert!(events_after_quarantine.iter().any(|ev| {
        ev.operation == CryptoOperation::OpenHotPath
            && ev.key_epoch == 1
            && ev.key_state == Some(KeyLifecycleState::Quarantined)
            && !ev.outcome_ok
    }));

    // Destroy epoch 1: zeroizes/removes private keys and leaves tombstone (epoch, pk_bundle_dig)
    ring.destroy_epoch(1)?;
    assert_eq!(ring.epoch_state(1), Some(KeyLifecycleState::Destroyed));
    let tombstone = ring.destroyed_tombstone(1);
    assert!(tombstone.is_some());
    if let Some(ts) = tombstone {
        assert_eq!(ts.key_epoch, 1);
        assert_eq!(ts.kem_pk_bundle_dig, Some(*ek_e1.pk_bundle_digest()));
        assert_eq!(ts.sig_pk_dig, Some(*vk_e1.sig_pk_digest()));
    }

    // Both hot path and archive path REJECT destroyed tombstone; resurrection is impossible
    assert_eq!(
        ring.open_authenticated_routed(&vk_e1, &env_e1, &ctx),
        Err(CtaiError::PolicyViolation)
    );
    assert_eq!(
        ring.open_archive_authenticated(&archive_cap, &vk_e1, &env_e1, &ctx),
        Err(CtaiError::PolicyViolation)
    );
    assert_eq!(
        ring.add_legacy_key(Some(&kem_e1), Some(&sig_e1)),
        Err(CtaiError::PolicyViolation)
    );

    // Zero-leakage telemetry assertion: debug formatting contains no plaintext or context data
    for ev in observer.snapshot() {
        let rendered = format!("{ev:?}");
        assert!(!rendered.contains("CONFIDENTIAL"));
        assert!(!rendered.contains("enterprise-tenant-01"));
        assert_eq!(ev.suite_id, SuiteId::CtaiInteropXWing);
    }

    Ok(())
}

// ============================================================================
// Pillar D: Durable Transactional Replay Prevention (`DurableFileReplayStore`)
// ============================================================================

fn unique_test_dir(label: &str) -> Result<std::path::PathBuf, CtaiError> {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| CtaiError::EntropyFailure)?
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "ctqc-m2-test-{label}-{}-{nanos}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).map_err(|_| CtaiError::StreamStateViolation)?;
    Ok(dir)
}

fn rpc_ctx(msg_id: &[u8], expires_at: i64) -> Result<ExpectedContext, CtaiError> {
    let schema = RequiredContextSchema::standard_rpc_v1();
    ExpectedContext::builder(&schema)
        .set("tenant", b"acme-rpc")
        .set("application", b"settlement-engine")
        .set("purpose", b"payment-command")
        .set("record_type", b"rpc-envelope")
        .set("object_id", b"acct-500")
        .set("policy_version", b"2026.2")
        .set("message_id", msg_id)
        .not_before_unix_s(expires_at.saturating_sub(300))
        .expires_at_unix_s(expires_at)
        .build()
}

#[test]
fn pillar_d_compute_replay_id_covers_all_four_core_envelope_types() -> Result<(), CtaiError> {
    let mut rng = test_rng(61)?;
    let exp = ctai_primitives::ExperimentalSuiteAccess::acknowledge_non_v1_profile();
    let policy = MinimumPolicy::interop_xwing(1, &exp);
    let recip_sk = DecapsulationSeed::<CtaiInteropXWing>::from_seed([0x61; 64], 1);
    let recip_ek = keygen_from_seed(&recip_sk)?;
    let recip2_sk = DecapsulationSeed::<CtaiInteropXWing>::from_seed([0x62; 64], 1);
    let recip2_ek = keygen_from_seed(&recip2_sk)?;
    let sender_sk = SigningSeed::<CtaiInteropXWing>::from_seed([0x63; 64], 1);
    let ctx = rpc_ctx(b"rpc-all-types", 5_000)?;
    let aad = ctx.to_canonical_aad()?;

    let env_01 = seal_authenticated_object(&mut rng, &recip_ek, &sender_sk, b"m1", &ctx, &policy)?;
    let env_02 = seal_multi_recipient(
        &mut rng,
        &[&recip_ek, &recip2_ek],
        RecipientMode::RoutingHint,
        Some(&sender_sk),
        b"m2",
        &aad,
        &policy,
    )?;
    let env_03 = sign_envelope(&mut rng, &sender_sk, b"m3", &aad, false, &policy)?;
    let mut sealer = StreamSealer::new(&mut rng, &recip_ek, &aad, &policy)?;
    let env_04 = sealer.seal_chunk(&mut rng, b"m4", true)?;

    let id_01 = compute_replay_id(&env_01, &ctx)?;
    let id_02 = compute_replay_id(&env_02, &ctx)?;
    let id_03 = compute_replay_id(&env_03, &ctx)?;
    let id_04 = compute_replay_id(&env_04, &ctx)?;

    // Deterministic for same wire+ctx and pairwise distinct across all 4 envelope types
    assert_eq!(id_01, compute_replay_id(&env_01, &ctx)?);
    assert_ne!(id_01, id_02);
    assert_ne!(id_01, id_03);
    assert_ne!(id_01, id_04);
    assert_ne!(id_02, id_03);
    assert_ne!(id_02, id_04);
    assert_ne!(id_03, id_04);

    // Context change yields different replay ID
    let other_ctx = rpc_ctx(b"rpc-other-id", 5_000)?;
    assert_ne!(id_01, compute_replay_id(&env_01, &other_ctx)?);
    Ok(())
}

#[test]
fn pillar_d_durable_replay_store_restart_rollback_garbage_and_compaction() -> Result<(), CtaiError>
{
    let test_dir = unique_test_dir("replay")?;
    let wal_path = test_dir.join("replay.wal");

    let mut rng = test_rng(71)?;
    let policy = MinimumPolicy::production_v1_compact(1);
    let recip_sk = DecapsulationSeed::<CtaiInteropXWing>::from_seed([0x71; 64], 2);
    let recip_ek = keygen_from_seed(&recip_sk)?;
    let sender_sk = SigningSeed::<CtaiInteropXWing>::from_seed([0x72; 64], 2);
    let sender_vk = sig_keygen_from_seed(&sender_sk)?;

    let ctx_1 = rpc_ctx(b"cmd-001", 10_000)?;
    let env_1 = seal_authenticated_object(
        &mut rng,
        &recip_ek,
        &sender_sk,
        b"debit-50",
        &ctx_1,
        &policy,
    )?;

    let ctx_2 = rpc_ctx(b"cmd-002", 20_000)?;
    let env_2 = seal_authenticated_object(
        &mut rng,
        &recip_ek,
        &sender_sk,
        b"debit-75",
        &ctx_2,
        &policy,
    )?;

    {
        let store =
            DurableFileReplayStore::open(&wal_path).map_err(|_| CtaiError::StreamStateViolation)?;

        // 1. Unauthenticated garbage MUST NOT burn replay table slots
        let mut tampered = env_1.clone();
        if let Some(last) = tampered.last_mut() {
            *last ^= 0xFF;
        }
        let mut bad_tx = store.begin_tx();
        assert_eq!(
            open_authenticated_object_once(
                &recip_sk,
                &sender_vk,
                &tampered,
                &ctx_1,
                &policy,
                &store,
                &mut bad_tx,
                9_900,
                30,
            ),
            Err(CtaiError::AuthenticationFailed)
        );
        store
            .commit_tx(bad_tx)
            .map_err(|_| CtaiError::StreamStateViolation)?;
        assert_eq!(
            store
                .entry_count()
                .map_err(|_| CtaiError::StreamStateViolation)?,
            0
        );

        // 2. Uncommitted transaction rollback MUST NOT burn the replay ID!
        {
            let mut rolled_back_tx = store.begin_tx();
            let pt = open_authenticated_object_once(
                &recip_sk,
                &sender_vk,
                &env_1,
                &ctx_1,
                &policy,
                &store,
                &mut rolled_back_tx,
                9_900,
                30,
            )?;
            assert_eq!(pt.as_slice(), b"debit-50");
            // Drop `rolled_back_tx` WITHOUT calling `commit_tx`
        }
        assert_eq!(
            store
                .entry_count()
                .map_err(|_| CtaiError::StreamStateViolation)?,
            0
        );

        // 3. Fresh delivery committed in transaction succeeds, duplicate in-process rejected
        let mut tx_ok = store.begin_tx();
        let pt_first = open_authenticated_object_once(
            &recip_sk, &sender_vk, &env_1, &ctx_1, &policy, &store, &mut tx_ok, 9_900, 30,
        )?;
        assert_eq!(pt_first.as_slice(), b"debit-50");
        // Duplicate within the same uncommitted transaction is ALSO rejected immediately
        assert_eq!(
            open_authenticated_object_once(
                &recip_sk, &sender_vk, &env_1, &ctx_1, &policy, &store, &mut tx_ok, 9_900, 30,
            ),
            Err(CtaiError::StreamStateViolation)
        );
        store
            .commit_tx(tx_ok)
            .map_err(|_| CtaiError::StreamStateViolation)?;

        // Also commit env_2 (expires at 20_000) so compaction retains it while pruning env_1
        let mut tx_2 = store.begin_tx();
        let pt_2 = open_authenticated_object_once(
            &recip_sk, &sender_vk, &env_2, &ctx_2, &policy, &store, &mut tx_2, 19_900, 30,
        )?;
        assert_eq!(pt_2.as_slice(), b"debit-75");
        store
            .commit_tx(tx_2)
            .map_err(|_| CtaiError::StreamStateViolation)?;

        // Duplicate after commit rejected
        let mut dup_tx = store.begin_tx();
        assert_eq!(
            open_authenticated_object_once(
                &recip_sk,
                &sender_vk,
                &env_1,
                &ctx_1,
                &policy,
                &store,
                &mut dup_tx,
                9_950,
                30,
            ),
            Err(CtaiError::StreamStateViolation)
        );
        // Drop store here to simulate process crash/restart!
    }

    // 4. Simulated process restart: re-open DurableFileReplayStore from disk!
    {
        let restarted =
            DurableFileReplayStore::open(&wal_path).map_err(|_| CtaiError::StreamStateViolation)?;
        assert_eq!(
            restarted
                .entry_count()
                .map_err(|_| CtaiError::StreamStateViolation)?,
            2
        );

        let mut dup_after_restart = restarted.begin_tx();
        assert_eq!(
            open_authenticated_object_once(
                &recip_sk,
                &sender_vk,
                &env_1,
                &ctx_1,
                &policy,
                &restarted,
                &mut dup_after_restart,
                9_960,
                30,
            ),
            Err(CtaiError::StreamStateViolation)
        );

        // 5. Compact WAL to watermark 15_000: prunes env_1 (expires 10_000), retains env_2 (expires 20_000)
        let pruned = restarted
            .compact_to_watermark(15_000)
            .map_err(|_| CtaiError::StreamStateViolation)?;
        assert_eq!(pruned, 1);
        assert_eq!(restarted.watermark_unix_s(), 15_000);
        assert_eq!(
            restarted
                .entry_count()
                .map_err(|_| CtaiError::StreamStateViolation)?,
            1
        );

        // After compaction, env_1 is below watermark -> rejected with PolicyViolation
        let mut below_wm_tx = restarted.begin_tx();
        assert_eq!(
            open_authenticated_object_once(
                &recip_sk,
                &sender_vk,
                &env_1,
                &ctx_1,
                &policy,
                &restarted,
                &mut below_wm_tx,
                9_960,
                30,
            ),
            Err(CtaiError::PolicyViolation)
        );
    }

    // 6. Re-open AFTER compaction: watermark and retained entry persist across restart!
    {
        let post_compact =
            DurableFileReplayStore::open(&wal_path).map_err(|_| CtaiError::StreamStateViolation)?;
        assert_eq!(post_compact.watermark_unix_s(), 15_000);
        assert_eq!(
            post_compact
                .entry_count()
                .map_err(|_| CtaiError::StreamStateViolation)?,
            1
        );

        let mut tx = post_compact.begin_tx();
        assert_eq!(
            open_authenticated_object_once(
                &recip_sk,
                &sender_vk,
                &env_2,
                &ctx_2,
                &policy,
                &post_compact,
                &mut tx,
                19_900,
                30,
            ),
            Err(CtaiError::StreamStateViolation)
        );
    }

    let _ = std::fs::remove_dir_all(&test_dir);
    Ok(())
}

// ============================================================================
// Pillar E: Linear-Token `VerifiedStreamReceipt` & Atomic Complete-Stream Sinks
// ============================================================================

#[test]
fn pillar_e_atomic_stream_memory_and_file_sinks_commit_and_abort_cleanly() -> Result<(), CtaiError>
{
    let test_dir = unique_test_dir("atomic-stream")?;
    let mut rng = test_rng(83)?;
    let policy = MinimumPolicy::production_v1_compact(1);
    let recip_sk = DecapsulationSeed::<CtaiInteropXWing>::from_seed([0x83; 64], 5);
    let recip_ek = keygen_from_seed(&recip_sk)?;
    let recip_dk = ExpandedDecapsulationKey::from_seed(&recip_sk)?;
    let ctx = standard_object_ctx(b"media-tenant")?;
    let aad = ctx.to_canonical_aad()?;

    let chunk_0_pt = b"chunk-0-header-";
    let chunk_1_pt = b"chunk-1-body-data-";
    let chunk_2_pt = b"chunk-2-trailer";
    let mut expected_full = Vec::new();
    expected_full.extend_from_slice(chunk_0_pt);
    expected_full.extend_from_slice(chunk_1_pt);
    expected_full.extend_from_slice(chunk_2_pt);

    let mut sealer = StreamSealer::new(&mut rng, &recip_ek, &aad, &policy)?;
    let c0 = sealer.seal_chunk(&mut rng, chunk_0_pt, false)?;
    let c1 = sealer.seal_chunk(&mut rng, chunk_1_pt, false)?;
    let c2 = sealer.seal_chunk(&mut rng, chunk_2_pt, true)?;

    // 1. Direct StreamOpener::finish_with_receipt yields verified metadata
    let mut direct_opener = StreamOpener::new(&recip_sk, aad.clone(), policy)?;
    let _ = direct_opener.open_chunk(&c0)?;
    let _ = direct_opener.open_chunk(&c1)?;
    let _ = direct_opener.open_chunk(&c2)?;
    let direct_rcpt = direct_opener.finish_with_receipt()?;
    assert_eq!(direct_rcpt.suite_id(), SuiteId::CtaiInteropXWing);
    assert_eq!(direct_rcpt.key_epoch(), 5);
    assert_eq!(direct_rcpt.total_chunks(), 3);
    assert_eq!(direct_rcpt.total_bytes(), expected_full.len() as u64);

    // 2. AtomicStreamOpener + BoundedMemorySink complete stream commits exact bytes & receipt
    let mem_sink = BoundedMemorySink::new(1024);
    let mut mem_opener = AtomicStreamOpener::new_expanded(&recip_dk, &ctx, policy, mem_sink)?;
    assert_eq!(mem_opener.push_chunk(&c0)?, chunk_0_pt.len());
    assert_eq!(mem_opener.push_chunk(&c1)?, chunk_1_pt.len());
    assert_eq!(mem_opener.push_chunk(&c2)?, chunk_2_pt.len());
    let (committed_mem, mem_rcpt) = mem_opener.finish_and_commit()?;
    assert_eq!(committed_mem.as_slice(), expected_full.as_slice());
    assert_eq!(mem_rcpt.stream_id(), direct_rcpt.stream_id());
    assert_eq!(mem_rcpt.suite_id(), SuiteId::CtaiInteropXWing);
    assert_eq!(mem_rcpt.key_epoch(), 5);
    assert_eq!(mem_rcpt.total_chunks(), 3);
    assert_eq!(mem_rcpt.total_bytes(), expected_full.len() as u64);

    // Audit receipt already consumed by finish_and_commit CANNOT commit a second unverified sink
    let mut rogue_sink = BoundedMemorySink::new(1024);
    rogue_sink.write_authenticated_chunk(&expected_full)?;
    assert_eq!(
        rogue_sink.commit(mem_rcpt),
        Err(CtaiError::StreamStateViolation)
    );

    // 3. AtomicStreamOpener + AtomicFileSink complete multi-chunk stream commits atomically
    let target_ok = test_dir.join("complete.bin");
    let file_sink_ok =
        AtomicFileSink::create(&target_ok).map_err(|_| CtaiError::StreamStateViolation)?;
    let staging_ok = file_sink_ok.staging_path().to_path_buf();
    assert!(staging_ok.exists());
    assert!(!target_ok.exists());

    let mut file_opener_ok = AtomicStreamOpener::new(&recip_sk, &ctx, policy, file_sink_ok)?;
    let _ = file_opener_ok.push_chunk(&c0)?;
    let _ = file_opener_ok.push_chunk(&c1)?;
    // Target MUST NOT exist before final chunk + finish_and_commit
    assert!(!target_ok.exists());
    let _ = file_opener_ok.push_chunk(&c2)?;
    let (committed_path, file_rcpt) = file_opener_ok.finish_and_commit()?;
    assert_eq!(committed_path, target_ok);
    assert!(target_ok.exists());
    assert!(!staging_ok.exists());
    assert_eq!(file_rcpt.total_chunks(), 3);
    assert_eq!(file_rcpt.total_bytes(), expected_full.len() as u64);
    let disk_bytes = std::fs::read(&target_ok).map_err(|_| CtaiError::StreamStateViolation)?;
    assert_eq!(disk_bytes, expected_full);

    // 4. Truncated stream finalized early leaves ZERO target file AND unlinks staging temp file!
    let target_trunc_finish = test_dir.join("truncated_finish.bin");
    let file_sink_tf = AtomicFileSink::create(&target_trunc_finish)
        .map_err(|_| CtaiError::StreamStateViolation)?;
    let staging_tf = file_sink_tf.staging_path().to_path_buf();
    assert!(staging_tf.exists());

    let mut opener_tf = AtomicStreamOpener::new(&recip_sk, &ctx, policy, file_sink_tf)?;
    let _ = opener_tf.push_chunk(&c0)?;
    let _ = opener_tf.push_chunk(&c1)?;
    // Missing c2 (is_final == 1) -> MUST fail StreamStateViolation & unlink staging file
    assert_eq!(
        opener_tf.finish_and_commit(),
        Err(CtaiError::StreamStateViolation)
    );
    assert!(!target_trunc_finish.exists());
    assert!(!staging_tf.exists());

    // 5. Truncated stream DROPPED without calling finish_and_commit leaves ZERO target & unlinks staging!
    let target_trunc_drop = test_dir.join("truncated_drop.bin");
    let staging_td;
    {
        let file_sink_td = AtomicFileSink::create(&target_trunc_drop)
            .map_err(|_| CtaiError::StreamStateViolation)?;
        staging_td = file_sink_td.staging_path().to_path_buf();
        assert!(staging_td.exists());

        let mut opener_td = AtomicStreamOpener::new(&recip_sk, &ctx, policy, file_sink_td)?;
        let _ = opener_td.push_chunk(&c0)?;
        // Drop opener_td mid-stream without calling finish_and_commit
    }
    assert!(!target_trunc_drop.exists());
    assert!(!staging_td.exists());

    // 6. Tampered mid-stream chunk immediately aborts & unlinks staging temp file!
    let target_tampered = test_dir.join("tampered.bin");
    let file_sink_bad =
        AtomicFileSink::create(&target_tampered).map_err(|_| CtaiError::StreamStateViolation)?;
    let staging_bad = file_sink_bad.staging_path().to_path_buf();
    let mut opener_bad = AtomicStreamOpener::new(&recip_sk, &ctx, policy, file_sink_bad)?;
    let _ = opener_bad.push_chunk(&c0)?;
    let mut bad_c1 = c1.clone();
    if let Some(last) = bad_c1.last_mut() {
        *last ^= 0x42;
    }
    assert_eq!(
        opener_bad.push_chunk(&bad_c1),
        Err(CtaiError::AuthenticationFailed)
    );
    assert!(!target_tampered.exists());
    assert!(!staging_bad.exists());

    let _ = std::fs::remove_dir_all(&test_dir);
    Ok(())
}

#[test]
fn pillar_a_to_e_edge_cases_and_fail_closed_invariants() -> Result<(), CtaiError> {
    // Pillar A: exact CTAI-CTX-v1 binary encoding + inverted time window rejection
    let tiny_schema = RequiredContextSchema::new(2, &["a", "b"], false);
    let tiny_ctx = ExpectedContext::builder(&tiny_schema)
        .set("b", b"22")
        .set("a", b"1")
        .build()?;
    let mut expected_tlv = Vec::new();
    expected_tlv.extend_from_slice(b"CTAI-CTX-v1\0");
    expected_tlv.extend_from_slice(&2u16.to_be_bytes());
    expected_tlv.extend_from_slice(&2u16.to_be_bytes());
    expected_tlv.extend_from_slice(&1u16.to_be_bytes());
    expected_tlv.extend_from_slice(b"a");
    expected_tlv.extend_from_slice(&1u32.to_be_bytes());
    expected_tlv.extend_from_slice(b"1");
    expected_tlv.extend_from_slice(&1u16.to_be_bytes());
    expected_tlv.extend_from_slice(b"b");
    expected_tlv.extend_from_slice(&2u32.to_be_bytes());
    expected_tlv.extend_from_slice(b"22");
    assert_eq!(tiny_ctx.to_canonical_aad()?, expected_tlv);

    let inverted_bounds = ExpectedContext::builder(&tiny_schema)
        .set("a", b"1")
        .set("b", b"2")
        .not_before_unix_s(2_000)
        .expires_at_unix_s(1_000)
        .build();
    assert_eq!(inverted_bounds, Err(CtaiError::PolicyViolation));

    // Pillar B: cross-suite receipt parse rejection + stricter epoch policy rejection
    let mut rng = test_rng(91)?;
    let policy = MinimumPolicy::production_v1_compact(1);
    let recip_sk = DecapsulationSeed::<CtaiInteropXWing>::from_seed([0x91; 64], 2);
    let recip_ek = keygen_from_seed(&recip_sk)?;
    let recip_dk = ExpandedDecapsulationKey::from_seed(&recip_sk)?;
    let sender_sk = SigningSeed::<CtaiInteropXWing>::from_seed([0x92; 64], 2);
    let sender_vk = sig_keygen_from_seed(&sender_sk)?;
    let obj_ctx = standard_object_ctx(b"tenant-edge")?;

    let signed_env = seal_authenticated_object(
        &mut rng,
        &recip_ek,
        &sender_sk,
        b"edge-msg",
        &obj_ctx,
        &policy,
    )?;
    assert!(inspect_header_untrusted(&signed_env)?.has_attached_signature_flag());
    let (_, rcpt) = open_authenticated_object_with_receipt(
        &recip_sk,
        &sender_vk,
        &signed_env,
        &obj_ctx,
        &policy,
    )?;
    let rcpt_bytes = rcpt.to_bytes()?;
    assert_eq!(
        SteNonRepudiationReceipt::<CtaiSovereignMaxFrodo>::from_bytes(&rcpt_bytes),
        Err(CtaiError::PolicyViolation)
    );
    let stricter_epoch_pol = MinimumPolicy::production_v1_compact(3);
    assert_eq!(
        verify_ste_receipt(
            &rcpt,
            &sender_vk,
            &recip_ek,
            b"edge-msg",
            &obj_ctx,
            &stricter_epoch_pol
        ),
        Err(CtaiError::KeyEpochExpired)
    );

    // Pillar C: verify_with_floor works after sign floor rises & quarantining primary fails closed
    let mut ring =
        CtqcKeyring::<CtaiInteropXWing>::new(LifecyclePolicy::new(2, 1, 2, 1, None, policy)?)?;
    ring.add_legacy_key(Some(&recip_sk), Some(&sender_sk))?;
    ring.promote_primary(2)?;
    let signed_container = ring.sign_primary(&mut rng, b"ledger-digest", &obj_ctx, false)?;
    let verified = ring.verify_with_floor(&sender_vk, &signed_container, None, &obj_ctx)?;
    assert_eq!(verified.as_slice(), b"ledger-digest");
    ring.quarantine_epoch(2)?;
    assert_eq!(ring.primary_epoch(), None);
    assert_eq!(
        ring.seal_authenticated_to(&mut rng, &recip_ek, b"blocked", &obj_ctx),
        Err(CtaiError::PolicyViolation)
    );

    // Pillar D: expanded_once, missing expiry rejection, expired timestamp rejection, watermark regression
    let test_dir = unique_test_dir("edge-replay")?;
    let wal_path = test_dir.join("edge.wal");
    let store =
        DurableFileReplayStore::open(&wal_path).map_err(|_| CtaiError::StreamStateViolation)?;
    let mut tx = store.begin_tx();
    // Context without expires_at_unix_s rejected
    assert_eq!(
        open_authenticated_object_expanded_once(
            &recip_dk,
            &sender_vk,
            &signed_env,
            &obj_ctx,
            &policy,
            &store,
            &mut tx,
            1_000,
            0,
        ),
        Err(CtaiError::PolicyViolation)
    );
    let r_ctx = rpc_ctx(b"edge-rpc-1", 5_000)?;
    let r_env = seal_authenticated_object(
        &mut rng,
        &recip_ek,
        &sender_sk,
        b"once-exp",
        &r_ctx,
        &policy,
    )?;
    // Expired timestamp rejected
    assert_eq!(
        open_authenticated_object_expanded_once(
            &recip_dk, &sender_vk, &r_env, &r_ctx, &policy, &store, &mut tx, 5_031, 30,
        ),
        Err(CtaiError::PolicyViolation)
    );
    // Valid expanded_once succeeds
    let pt_once = open_authenticated_object_expanded_once(
        &recip_dk, &sender_vk, &r_env, &r_ctx, &policy, &store, &mut tx, 4_900, 30,
    )?;
    assert_eq!(pt_once.as_slice(), b"once-exp");
    store
        .commit_tx(tx)
        .map_err(|_| CtaiError::StreamStateViolation)?;
    let _ = store
        .compact_to_watermark(1_000)
        .map_err(|_| CtaiError::StreamStateViolation)?;
    assert!(matches!(
        store.compact_to_watermark(999),
        Err(ReplayStoreError::WatermarkRegression)
    ));
    let _ = std::fs::remove_dir_all(&test_dir);

    // Pillar E: BoundedMemorySink cap enforcement & mismatched-byte receipt rejection
    let aad = obj_ctx.to_canonical_aad()?;
    let mut sealer = StreamSealer::new(&mut rng, &recip_ek, &aad, &policy)?;
    let chunk = sealer.seal_chunk(&mut rng, b"0123456789abcdef", true)?;

    let tiny_sink = BoundedMemorySink::new(8);
    let mut tiny_opener = AtomicStreamOpener::new(&recip_sk, &obj_ctx, policy, tiny_sink)?;
    assert_eq!(
        tiny_opener.push_chunk(&chunk),
        Err(CtaiError::StreamStateViolation)
    );
    assert_eq!(
        tiny_opener.finish_and_commit(),
        Err(CtaiError::StreamStateViolation)
    );

    let mut direct = StreamOpener::new(&recip_sk, aad, policy)?;
    let _ = direct.open_chunk(&chunk)?;
    let valid_rcpt = direct.finish_with_receipt()?;
    let mut wrong_len_sink = BoundedMemorySink::new(64);
    wrong_len_sink.write_authenticated_chunk(b"short")?;
    assert_eq!(
        wrong_len_sink.commit(valid_rcpt),
        Err(CtaiError::StreamStateViolation)
    );

    Ok(())
}

#[test]
fn split_custody_authenticated_envelope_and_fault_hardened_verify() -> Result<(), CtaiError> {
    use ctai_combiners::{
        ComponentSeed, LocalSplitKemCustody, LocalSplitSigCustody, SplitKemCustody, SplitSigCustody,
    };
    use ctai_envelope::{
        open_authenticated_split_custody, open_authenticated_split_custody_with_receipt,
        seal_authenticated_split_custody, sign_envelope_split_custody,
        verify_signed_envelope_fault_hardened,
    };
    use ctai_primitives::AlgId;

    let mut rng = test_rng(91)?;
    let ctx = standard_object_ctx(b"tenant-split")?;

    // 1. 0x0201 Interop X-Wing split-custody KEM + split-custody Sig
    {
        let policy = MinimumPolicy::production_v1_compact(1);
        let recip_kem = LocalSplitKemCustody::<CtaiInteropXWing>::from_independent_seeds(
            1,
            &[
                ComponentSeed::new(AlgId::X25519, [0xA1; 64]),
                ComponentSeed::new(AlgId::MlKem768, [0xA2; 64]),
            ],
        )?;
        let sender_sig = LocalSplitSigCustody::<CtaiInteropXWing>::from_independent_seeds(
            1,
            &[
                ComponentSeed::new(AlgId::MlDsa65, [0xA3; 64]),
                ComponentSeed::new(AlgId::Ed25519, [0xA4; 64]),
            ],
        )?;

        let pt = b"zero-mpc split custody authenticated payload";
        let env = seal_authenticated_split_custody(
            &mut rng,
            recip_kem.encapsulation_key(),
            &sender_sig,
            pt,
            &ctx,
            &policy,
        )?;
        let opened = open_authenticated_split_custody(
            &recip_kem,
            sender_sig.verifying_key(),
            &env,
            &ctx,
            &policy,
        )?;
        assert_eq!(opened.as_slice(), pt);

        let (opened2, rcpt) = open_authenticated_split_custody_with_receipt(
            &recip_kem,
            sender_sig.verifying_key(),
            &env,
            &ctx,
            &policy,
        )?;
        assert_eq!(opened2.as_slice(), pt);
        verify_ste_receipt(
            &rcpt,
            sender_sig.verifying_key(),
            recip_kem.encapsulation_key(),
            pt,
            &ctx,
            &policy,
        )?;

        // Interop: split-custody sealed envelope opens with standard single-seed recipient
        let std_recip_sk = DecapsulationSeed::<CtaiInteropXWing>::from_seed([0xA5; 64], 1);
        let std_recip_ek = keygen_from_seed(&std_recip_sk)?;
        let env_to_std = seal_authenticated_split_custody(
            &mut rng,
            &std_recip_ek,
            &sender_sig,
            pt,
            &ctx,
            &policy,
        )?;
        let std_opened = open_authenticated_object(
            &std_recip_sk,
            sender_sig.verifying_key(),
            &env_to_std,
            &ctx,
            &policy,
        )?;
        assert_eq!(std_opened.as_slice(), pt);

        // Interop: standard single-seed sealed envelope opens with split-custody recipient
        let std_sender_sk = SigningSeed::<CtaiInteropXWing>::from_seed([0xA6; 64], 1);
        let std_sender_vk = sig_keygen_from_seed(&std_sender_sk)?;
        let env_from_std = seal_authenticated_object(
            &mut rng,
            recip_kem.encapsulation_key(),
            &std_sender_sk,
            pt,
            &ctx,
            &policy,
        )?;
        let split_opened = open_authenticated_split_custody(
            &recip_kem,
            &std_sender_vk,
            &env_from_std,
            &ctx,
            &policy,
        )?;
        assert_eq!(split_opened.as_slice(), pt);

        // 0x03 split-custody sign + fault-hardened verify + tamper rejection
        let aad = ctx.to_canonical_aad()?;
        let signed = sign_envelope_split_custody(&mut rng, &sender_sig, pt, &aad, false, &policy)?;
        let verified = verify_signed_envelope_fault_hardened(
            sender_sig.verifying_key(),
            &signed,
            None,
            &aad,
            &policy,
        )?;
        assert_eq!(verified.as_slice(), pt);

        let mut bad_signed = signed.clone();
        if let Some(last) = bad_signed.last_mut() {
            *last ^= 0x01;
        }
        assert_eq!(
            verify_signed_envelope_fault_hardened(
                sender_sig.verifying_key(),
                &bad_signed,
                None,
                &aad,
                &policy,
            ),
            Err(CtaiError::AuthenticationFailed)
        );
    }

    // 2. 0x0102 Default Sovereign Max Frodo split-custody KEM (3 independent domains) + Dual-PQC Sig (2 domains)
    {
        let policy = MinimumPolicy::production_v1_sovereign(1);
        let recip_kem = LocalSplitKemCustody::<CtaiSovereignMaxFrodo>::from_independent_seeds(
            1,
            &[
                ComponentSeed::new(AlgId::X448, [0xB1; 64]),
                ComponentSeed::new(AlgId::MlKem1024, [0xB2; 64]),
                ComponentSeed::new(AlgId::FrodoKem1344Shake, [0xB3; 64]),
            ],
        )?;
        let sender_sig = LocalSplitSigCustody::<CtaiSovereignMaxFrodo>::from_independent_seeds(
            1,
            &[
                ComponentSeed::new(AlgId::MlDsa87, [0xB4; 64]),
                ComponentSeed::new(AlgId::SlhDsaShake256f, [0xB5; 64]),
            ],
        )?;

        let pt = b"sovereign-0x0102-zero-mpc-split-custody";
        let env = seal_authenticated_split_custody(
            &mut rng,
            recip_kem.encapsulation_key(),
            &sender_sig,
            pt,
            &ctx,
            &policy,
        )?;
        let (opened, rcpt) = open_authenticated_split_custody_with_receipt(
            &recip_kem,
            sender_sig.verifying_key(),
            &env,
            &ctx,
            &policy,
        )?;
        assert_eq!(opened.as_slice(), pt);
        verify_ste_receipt(
            &rcpt,
            sender_sig.verifying_key(),
            recip_kem.encapsulation_key(),
            pt,
            &ctx,
            &policy,
        )?;
    }

    Ok(())
}
