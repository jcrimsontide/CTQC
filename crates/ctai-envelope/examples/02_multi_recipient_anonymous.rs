//! Multi-recipient broadcast (`0x02 MultiRecip`) in `RoutingHint` and `Anonymous` modes.
//!
//! # What This Demonstrates
//! - Sealing a single broadcast payload to 3 enrolled recipients (Alice, Bob, Charlie) under
//!   [`DefaultSovereignSuite`] (`0x0102`) with hardened `StE` sender authentication and shuffled
//!   recipient slots (Fisher–Yates unbiased permutation).
//! - Comparing [`RecipientMode::RoutingHint`] (unlinkable 16-byte `KMAC256` routing tags) vs.
//!   [`RecipientMode::Anonymous`] (`0x00^16` recipient tags, constant-time slot trial, and
//!   unconditional payload AEAD open using a dummy DEK when no slot matches).
//! - Confirming every enrolled recipient decrypts and authenticates cleanly while an absent
//!   outsider (`Eve`) fails uniformly with [`CtaiError::AuthenticationFailed`].
//!
//! # Why It Matters for Post-Quantum Security
//! Standard multi-recipient schemes often leak recipient identities on the wire or leak
//! membership via timing side channels when an outsider aborts early before payload AEAD
//! decryption. `CTAI-PQ-ENV v1` `MultiRecip` (`Anonymous` mode) hides slot ordering and
//! recipients, binds the sorted recipient-set digest inside the inner `StE` signature, and
//! executes identical cryptographic work for enrolled and non-enrolled openers.
//!
//! # Run
//! ```sh
//! cargo run --release -p ctai-envelope --example 02_multi_recipient_anonymous
//! ```

use ctai_combiners::{keygen_from_seed, sig_keygen_from_seed};
use ctai_envelope::{EnvelopeSuite, RecipientMode, open_multi_recipient, seal_multi_recipient};
use ctai_primitives::drbg::{CtaiDrbg, CtaiRng, OsEntropy};
use ctai_primitives::{
    CtaiError, DecapsulationSeed, DefaultSovereignSuite, EncapsulationKey, ExperimentalSuiteAccess,
    MinimumPolicy, SigningSeed, Suite, VerifyingKey,
};
use zeroize::Zeroizing;

fn generate_kem_keypair<S: EnvelopeSuite>(
    rng: &mut CtaiDrbg<OsEntropy>,
    epoch: u32,
) -> Result<(DecapsulationSeed<S>, EncapsulationKey<S>), CtaiError> {
    let mut seed = Zeroizing::new([0u8; 64]);
    rng.fill_bytes(&mut *seed)?;
    let sk = DecapsulationSeed::<S>::from_seed(*seed, epoch);
    let ek = keygen_from_seed(&sk)?;
    Ok((sk, ek))
}

fn generate_sig_keypair<S: EnvelopeSuite>(
    rng: &mut CtaiDrbg<OsEntropy>,
    epoch: u32,
) -> Result<(SigningSeed<S>, VerifyingKey<S>), CtaiError> {
    let mut seed = Zeroizing::new([0u8; 64]);
    rng.fill_bytes(&mut *seed)?;
    let sk = SigningSeed::<S>::from_seed(*seed, epoch);
    let vk = sig_keygen_from_seed(&sk)?;
    Ok((sk, vk))
}

struct BroadcastCheck<'a> {
    envelope: &'a [u8],
    aad: &'a [u8],
    expected_pt: &'a [u8],
    sender_vk: &'a VerifyingKey<DefaultSovereignSuite>,
    policy: &'a MinimumPolicy,
}

fn verify_recipients_and_outsider(
    label: &str,
    check: &BroadcastCheck<'_>,
    enrolled: &[(&str, &DecapsulationSeed<DefaultSovereignSuite>)],
    outsider: (&str, &DecapsulationSeed<DefaultSovereignSuite>),
) -> Result<(), CtaiError> {
    for (name, sk) in enrolled {
        let opened = open_multi_recipient(
            sk,
            Some(check.sender_vk),
            check.envelope,
            check.aad,
            check.policy,
        )?;
        if opened.as_slice() != check.expected_pt {
            return Err(CtaiError::AuthenticationFailed);
        }
        println!("  [OK] {label}: {name} opened & verified StE signature");
    }

    let (outsider_name, outsider_sk) = outsider;
    match open_multi_recipient(
        outsider_sk,
        Some(check.sender_vk),
        check.envelope,
        check.aad,
        check.policy,
    ) {
        Err(CtaiError::AuthenticationFailed) => {
            println!("  [OK] {label}: outsider {outsider_name} rejected with AuthenticationFailed");
            Ok(())
        }
        Err(other) => Err(other),
        Ok(_) => Err(CtaiError::PolicyViolation),
    }
}

fn main() -> Result<(), CtaiError> {
    println!("=== 02: Multi-Recipient Broadcast (RoutingHint & Anonymous Modes) ===");

    let mut rng = CtaiDrbg::new_from_entropy(OsEntropy)?;
    let exp = ExperimentalSuiteAccess::acknowledge_non_v1_profile();
    let policy = MinimumPolicy::sovereign_max(1, &exp);

    // 1. Provision 3 enrolled recipients (Alice, Bob, Charlie), 1 outsider (Eve), and sender.
    let (alice_sk, alice_ek) = generate_kem_keypair::<DefaultSovereignSuite>(&mut rng, 1)?;
    let (bob_sk, bob_ek) = generate_kem_keypair::<DefaultSovereignSuite>(&mut rng, 1)?;
    let (charlie_sk, charlie_ek) = generate_kem_keypair::<DefaultSovereignSuite>(&mut rng, 1)?;
    let (eve_sk, _eve_ek) = generate_kem_keypair::<DefaultSovereignSuite>(&mut rng, 1)?;
    let (sender_sk, sender_vk) = generate_sig_keypair::<DefaultSovereignSuite>(&mut rng, 1)?;

    let recipients = [&alice_ek, &bob_ek, &charlie_ek];
    let enrolled = [
        ("Alice", &alice_sk),
        ("Bob", &bob_sk),
        ("Charlie", &charlie_sk),
    ];
    let payload = b"Council emergency key-rotation directive: activate epoch 2 at 00:00 UTC.";
    let aad = b"channel:council-broadcast|epoch:1";

    // 2. Seal in RoutingHint mode (unlinkable 16-byte KMAC256 slot tags) with StE signature.
    let hint_env = seal_multi_recipient(
        &mut rng,
        &recipients,
        RecipientMode::RoutingHint,
        Some(&sender_sk),
        payload,
        aad,
        &policy,
    )?;
    println!(
        "[1] Sealed RoutingHint MultiRecip envelope ({} bytes, 3 shuffled slots)",
        hint_env.len()
    );
    verify_recipients_and_outsider(
        "RoutingHint",
        &BroadcastCheck {
            envelope: &hint_env,
            aad,
            expected_pt: payload,
            sender_vk: &sender_vk,
            policy: &policy,
        },
        &enrolled,
        ("Eve", &eve_sk),
    )?;

    // 3. Seal in Anonymous mode (0x00^16 tags, constant-time slot trial + dummy-key payload open).
    let anon_env = seal_multi_recipient(
        &mut rng,
        &recipients,
        RecipientMode::Anonymous,
        Some(&sender_sk),
        payload,
        aad,
        &policy,
    )?;

    // Inspect slot 0's 16-byte routing tag after 16 B header + 24 B nonce + 2 B recip_count.
    let tag_offset = 16 + DefaultSovereignSuite::AEAD_NONCE_BYTES + 2;
    let slot0_tag = anon_env
        .get(tag_offset..tag_offset + 16)
        .ok_or(CtaiError::MalformedHeader)?;
    if slot0_tag != [0u8; 16] {
        return Err(CtaiError::MalformedHeader);
    }

    println!(
        "[2] Sealed Anonymous MultiRecip envelope ({} bytes, slot-0 tag={:02X?} = 0x00^16)",
        anon_env.len(),
        slot0_tag
    );
    verify_recipients_and_outsider(
        "Anonymous",
        &BroadcastCheck {
            envelope: &anon_env,
            aad,
            expected_pt: payload,
            sender_vk: &sender_vk,
            policy: &policy,
        },
        &enrolled,
        ("Eve", &eve_sk),
    )?;

    Ok(())
}
