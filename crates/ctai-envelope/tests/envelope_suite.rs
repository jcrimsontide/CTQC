//! Comprehensive functional, security-invariant, and negative-abuse tests for `ctai-envelope`.

use ctai_combiners::{keygen_from_seed, sig_keygen_from_seed};
use ctai_envelope::{
    EnvelopeSuite, RecipientMode, StreamOpener, StreamSealer, TlvEntry, open_envelope,
    open_multi_recipient, seal_envelope, seal_multi_recipient, sign_envelope,
    verify_signed_envelope, wire,
};
use ctai_primitives::drbg::{CtaiDrbg, CtaiRng, EntropySource};
use ctai_primitives::{
    Cnsa2Strict, CtaiError, CtaiInteropXWing, CtaiSovereignBalanced, CtaiSovereignMaxFrodo,
    CtaiSovereignMaxHqc, DecapsulationSeed, MinimumPolicy, SigningSeed,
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

#[test]
fn single_recip_all_suites_roundtrip_sig_epoch_policy_and_trailing_bytes() -> Result<(), CtaiError>
{
    fn exercise<S: EnvelopeSuite>(policy: MinimumPolicy, seed_tag: u8) -> Result<(), CtaiError> {
        let mut rng = test_rng(seed_tag)?;
        let recip_sk = DecapsulationSeed::<S>::from_seed([seed_tag; 64], 5);
        let recip_ek = keygen_from_seed(&recip_sk)?;
        let sender_sk = SigningSeed::<S>::from_seed([seed_tag.wrapping_add(1); 64], 5);
        let sender_vk = sig_keygen_from_seed(&sender_sk)?;

        let msg = b"CTAI-PQ-ENV v1 SingleRecip confidential message";
        let aad = b"context:vault-record-42";

        // 1. Anonymous sealed box (no attached sig)
        let env = seal_envelope(&mut rng, &recip_ek, None, msg, aad, &policy)?;
        let opened = open_envelope(&recip_sk, None, &env, aad, &policy)?;
        assert_eq!(opened.as_slice(), msg.as_slice());

        // 2. Trailing byte MUST be rejected with MalformedHeader
        let mut with_trailer = env.clone();
        with_trailer.push(0x00);
        assert_eq!(
            open_envelope(&recip_sk, None, &with_trailer, aad, &policy),
            Err(CtaiError::MalformedHeader)
        );

        // 3. Wrong AAD MUST fail with AuthenticationFailed
        assert_eq!(
            open_envelope(&recip_sk, None, &env, b"wrong-aad", &policy),
            Err(CtaiError::AuthenticationFailed)
        );

        // 4. Spoofed wire epoch (bumping byte offset 8..12 from 5 to 6) MUST be rejected
        let mut spoofed_epoch = env.clone();
        if let Some(ep) = spoofed_epoch.get_mut(8..12) {
            ep.copy_from_slice(&6u32.to_be_bytes());
        }
        assert_eq!(
            open_envelope(&recip_sk, None, &spoofed_epoch, aad, &policy),
            Err(CtaiError::KeyEpochExpired)
        );

        // 5. Expired key epoch under stricter policy MUST be rejected on BOTH seal and open
        let strict_epoch_pol = policy.with_min_key_epoch(6);
        assert_eq!(
            seal_envelope(&mut rng, &recip_ek, None, msg, aad, &strict_epoch_pol),
            Err(CtaiError::KeyEpochExpired)
        );
        assert_eq!(
            open_envelope(&recip_sk, None, &env, aad, &strict_epoch_pol),
            Err(CtaiError::KeyEpochExpired)
        );

        // 6. Attached sender signature (bit2=1)
        let mut sig_pol = policy;
        sig_pol.require_sender_signature = true;
        // Missing sender_sk fails policy on seal
        assert_eq!(
            seal_envelope(&mut rng, &recip_ek, None, msg, aad, &sig_pol),
            Err(CtaiError::PolicyViolation)
        );
        // Unsigned envelope fails policy on open
        assert_eq!(
            open_envelope(&recip_sk, Some(&sender_vk), &env, aad, &sig_pol),
            Err(CtaiError::PolicyViolation)
        );

        let signed_env = seal_envelope(&mut rng, &recip_ek, Some(&sender_sk), msg, aad, &sig_pol)?;
        let opened_signed = open_envelope(&recip_sk, Some(&sender_vk), &signed_env, aad, &sig_pol)?;
        assert_eq!(opened_signed.as_slice(), msg.as_slice());

        // Missing expected_sender_pk when bit2=1 MUST fail PolicyViolation
        assert_eq!(
            open_envelope(&recip_sk, None, &signed_env, aad, &policy),
            Err(CtaiError::PolicyViolation)
        );

        // Wrong expected_sender_pk MUST fail AuthenticationFailed
        let wrong_sender_sk = SigningSeed::<S>::from_seed([seed_tag.wrapping_add(99); 64], 5);
        let wrong_sender_vk = sig_keygen_from_seed(&wrong_sender_sk)?;
        assert_eq!(
            open_envelope(
                &recip_sk,
                Some(&wrong_sender_vk),
                &signed_env,
                aad,
                &sig_pol
            ),
            Err(CtaiError::AuthenticationFailed)
        );

        Ok(())
    }

    let exp = ctai_primitives::ExperimentalSuiteAccess::acknowledge_non_v1_profile();
    let sov = MinimumPolicy::sovereign_max(1, &exp);
    let bal_pol = MinimumPolicy::sovereign_max(1, &exp)
        .with_min_pq_sig_families(1)
        .with_require_mrae(false);
    let interop = MinimumPolicy::interop_xwing(1, &exp);
    let cnsa = MinimumPolicy::cnsa2_strict_opt_in(1, &exp);

    exercise::<CtaiSovereignMaxHqc>(sov, 1)?;
    exercise::<CtaiSovereignMaxFrodo>(sov, 2)?;
    exercise::<CtaiSovereignBalanced>(bal_pol, 3)?;
    exercise::<CtaiInteropXWing>(interop, 4)?;
    exercise::<Cnsa2Strict>(cnsa, 5)?;

    // Downgrade check: default SovereignMax policy MUST reject 0x0301 CNSA-2.0-Strict on BOTH seal & open
    let mut rng = test_rng(77)?;
    let cnsa_sk = DecapsulationSeed::<Cnsa2Strict>::from_seed([0x77; 64], 5);
    let cnsa_ek = keygen_from_seed(&cnsa_sk)?;
    assert_eq!(
        seal_envelope(&mut rng, &cnsa_ek, None, b"hi", b"", &sov),
        Err(CtaiError::PolicyViolation)
    );
    let cnsa_env = seal_envelope(&mut rng, &cnsa_ek, None, b"hi", b"", &cnsa)?;
    assert_eq!(
        open_envelope(&cnsa_sk, None, &cnsa_env, b"", &sov),
        Err(CtaiError::PolicyViolation)
    );

    // Cross-suite check: 0x0101 envelope MUST be rejected when opened as 0x0201
    let hqc_sk = DecapsulationSeed::<CtaiSovereignMaxHqc>::from_seed([0x11; 64], 5);
    let hqc_ek = keygen_from_seed(&hqc_sk)?;
    let xw_sk = DecapsulationSeed::<CtaiInteropXWing>::from_seed([0x22; 64], 5);
    let hqc_env = seal_envelope(&mut rng, &hqc_ek, None, b"cross-suite", b"", &sov)?;
    assert_eq!(
        open_envelope(&xw_sk, None, &hqc_env, b"", &interop),
        Err(CtaiError::PolicyViolation)
    );

    Ok(())
}

#[test]
fn multi_recip_routing_hint_anonymous_signed_and_cnsa_forbidden() -> Result<(), CtaiError> {
    let mut rng = test_rng(31)?;
    let exp = ctai_primitives::ExperimentalSuiteAccess::acknowledge_non_v1_profile();
    let sov = MinimumPolicy::sovereign_max(1, &exp);

    // 0x0101 MultiRecip (3 recipients, RoutingHint mode + attached sender sig)
    let sk1 = DecapsulationSeed::<CtaiSovereignMaxHqc>::from_seed([0x11; 64], 2);
    let sk2 = DecapsulationSeed::<CtaiSovereignMaxHqc>::from_seed([0x22; 64], 3);
    let sk3 = DecapsulationSeed::<CtaiSovereignMaxHqc>::from_seed([0x33; 64], 4);
    let ek1 = keygen_from_seed(&sk1)?;
    let ek2 = keygen_from_seed(&sk2)?;
    let ek3 = keygen_from_seed(&sk3)?;
    let outsider_sk = DecapsulationSeed::<CtaiSovereignMaxHqc>::from_seed([0x99; 64], 4);

    let sender_sk = SigningSeed::<CtaiSovereignMaxHqc>::from_seed([0x55; 64], 4);
    let sender_vk = sig_keygen_from_seed(&sender_sk)?;

    let pt = b"multi-recipient classified broadcast";
    let aad = b"group:council";
    let env = seal_multi_recipient(
        &mut rng,
        &[&ek1, &ek2, &ek3],
        RecipientMode::RoutingHint,
        Some(&sender_sk),
        pt,
        aad,
        &sov,
    )?;

    assert_eq!(
        open_multi_recipient(&sk1, Some(&sender_vk), &env, aad, &sov)?.as_slice(),
        pt.as_slice()
    );
    assert_eq!(
        open_multi_recipient(&sk2, Some(&sender_vk), &env, aad, &sov)?.as_slice(),
        pt.as_slice()
    );
    assert_eq!(
        open_multi_recipient(&sk3, Some(&sender_vk), &env, aad, &sov)?.as_slice(),
        pt.as_slice()
    );
    // Outsider fails uniformly with AuthenticationFailed
    assert_eq!(
        open_multi_recipient(&outsider_sk, Some(&sender_vk), &env, aad, &sov),
        Err(CtaiError::AuthenticationFailed)
    );

    // Duplicate recipient in RoutingHint mode MUST be rejected
    assert_eq!(
        seal_multi_recipient(
            &mut rng,
            &[&ek1, &ek1],
            RecipientMode::RoutingHint,
            None,
            pt,
            aad,
            &sov
        ),
        Err(CtaiError::MalformedHeader)
    );

    // 0x0102 Anonymous mode (recip_id_tag = 0x00^16, XChaCha20-SIV 56B wrap, trial decapsulation)
    let f_sk1 = DecapsulationSeed::<CtaiSovereignMaxFrodo>::from_seed([0xA1; 64], 2);
    let f_sk2 = DecapsulationSeed::<CtaiSovereignMaxFrodo>::from_seed([0xA2; 64], 2);
    let f_ek1 = keygen_from_seed(&f_sk1)?;
    let f_ek2 = keygen_from_seed(&f_sk2)?;
    let anon_env = seal_multi_recipient(
        &mut rng,
        &[&f_ek1, &f_ek2],
        RecipientMode::Anonymous,
        None,
        b"anonymous-slot-secret",
        b"anon-aad",
        &sov,
    )?;
    assert_eq!(
        open_multi_recipient(&f_sk1, None, &anon_env, b"anon-aad", &sov)?.as_slice(),
        b"anonymous-slot-secret".as_slice()
    );
    assert_eq!(
        open_multi_recipient(&f_sk2, None, &anon_env, b"anon-aad", &sov)?.as_slice(),
        b"anonymous-slot-secret".as_slice()
    );

    // 0x0301 CNSA-2.0-Strict strictly FORBIDS MultiRecip even under opt-in CNSA policy
    let cnsa = MinimumPolicy::cnsa2_strict_opt_in(1, &exp);
    let c_sk = DecapsulationSeed::<Cnsa2Strict>::from_seed([0xC1; 64], 2);
    let c_ek = keygen_from_seed(&c_sk)?;
    assert_eq!(
        seal_multi_recipient(
            &mut rng,
            &[&c_ek],
            RecipientMode::RoutingHint,
            None,
            pt,
            aad,
            &cnsa
        ),
        Err(CtaiError::PolicyViolation)
    );

    Ok(())
}

#[test]
fn signed_envelope_attached_and_detached_roundtrip_and_tamper() -> Result<(), CtaiError> {
    let mut rng = test_rng(44)?;
    let exp = ctai_primitives::ExperimentalSuiteAccess::acknowledge_non_v1_profile();
    let interop = MinimumPolicy::interop_xwing(1, &exp);
    let sk = SigningSeed::<CtaiInteropXWing>::from_seed([0x44; 64], 7);
    let vk = sig_keygen_from_seed(&sk)?;

    let payload = b"firmware release manifest v0.1";
    let aad = b"channel:stable";

    // Attached (bit0 = 0)
    let attached = sign_envelope(&mut rng, &sk, payload, aad, false, &interop)?;
    let recovered = verify_signed_envelope(&vk, &attached, None, aad, &interop)?;
    assert_eq!(recovered, payload);
    assert_eq!(
        verify_signed_envelope(&vk, &attached, None, b"wrong-aad", &interop),
        Err(CtaiError::AuthenticationFailed)
    );

    // Detached (bit0 = 1)
    let detached = sign_envelope(&mut rng, &sk, payload, aad, true, &interop)?;
    let empty = verify_signed_envelope(&vk, &detached, Some(payload), aad, &interop)?;
    assert!(empty.is_empty());
    assert_eq!(
        verify_signed_envelope(&vk, &detached, Some(b"tampered"), aad, &interop),
        Err(CtaiError::AuthenticationFailed)
    );
    assert_eq!(
        verify_signed_envelope(&vk, &detached, None, aad, &interop),
        Err(CtaiError::MalformedHeader)
    );

    Ok(())
}

#[test]
fn stream_sealer_opener_multichunk_truncation_reorder_post_final_and_cnsa() -> Result<(), CtaiError>
{
    fn run_stream<S: EnvelopeSuite>(policy: MinimumPolicy, seed: u8) -> Result<(), CtaiError> {
        let mut rng = test_rng(seed)?;
        let sk = DecapsulationSeed::<S>::from_seed([seed; 64], 3);
        let ek = keygen_from_seed(&sk)?;
        let aad = b"stream:backup-001";

        let mut sealer = StreamSealer::new(&mut rng, &ek, aad, &policy)?;
        let c0 = sealer.seal_chunk(&mut rng, b"chunk-zero-", false)?;
        let c1 = sealer.seal_chunk(&mut rng, b"chunk-one-", false)?;
        let c2 = sealer.seal_chunk(&mut rng, b"chunk-final!", true)?;
        // Post-final seal MUST fail
        assert_eq!(
            sealer.seal_chunk(&mut rng, b"extra", true),
            Err(CtaiError::StreamStateViolation)
        );

        // Normal ordered open + explicit finish()
        let mut opener = StreamOpener::new(&sk, aad.to_vec(), policy)?;
        let mut full = Vec::new();
        full.extend_from_slice(&opener.open_chunk(&c0)?);
        full.extend_from_slice(&opener.open_chunk(&c1)?);
        full.extend_from_slice(&opener.open_chunk(&c2)?);
        // Post-final open MUST fail
        assert_eq!(opener.open_chunk(&c2), Err(CtaiError::StreamStateViolation));
        opener.finish()?;
        assert_eq!(full, b"chunk-zero-chunk-one-chunk-final!");

        // Truncated stream (missing final chunk) MUST fail finish()
        let mut trunc = StreamOpener::new(&sk, aad.to_vec(), policy)?;
        let _ = trunc.open_chunk(&c0)?;
        let _ = trunc.open_chunk(&c1)?;
        assert_eq!(trunc.finish(), Err(CtaiError::StreamStateViolation));

        // Reordered stream (c0 -> c2 skipping c1) MUST fail StreamStateViolation
        let mut reord = StreamOpener::new(&sk, aad.to_vec(), policy)?;
        let _ = reord.open_chunk(&c0)?;
        assert_eq!(reord.open_chunk(&c2), Err(CtaiError::StreamStateViolation));

        // Stream cap enforcement
        let tiny_pol = policy.with_max_stream_bytes(15);
        let mut capped = StreamOpener::new(&sk, aad.to_vec(), tiny_pol)?;
        let _ = capped.open_chunk(&c0)?; // 11 B ok
        assert_eq!(
            capped.open_chunk(&c1), // 11 + 10 = 21 > 15
            Err(CtaiError::StreamStateViolation)
        );

        Ok(())
    }

    let exp = ctai_primitives::ExperimentalSuiteAccess::acknowledge_non_v1_profile();
    run_stream::<CtaiSovereignMaxHqc>(MinimumPolicy::sovereign_max(1, &exp), 61)?;
    run_stream::<Cnsa2Strict>(MinimumPolicy::cnsa2_strict_opt_in(1, &exp), 62)?;
    Ok(())
}

#[test]
fn strict_tlv_parser_rejects_unsorted_duplicate_and_critical_tags() -> Result<(), CtaiError> {
    // Valid ascending non-critical TLVs (< 0x8000)
    let encoded = wire::encode_tlvs(&[
        TlvEntry {
            tag: 0x0001,
            value: b"a".to_vec(),
        },
        TlvEntry {
            tag: 0x0002,
            value: b"bb".to_vec(),
        },
    ])?;
    let parsed = wire::parse_tlvs(&encoded)?;
    assert_eq!(parsed.len(), 2);

    // Unsorted tags rejected
    let unsorted = [0x00, 0x02, 0x00, 0x01, b'a', 0x00, 0x01, 0x00, 0x01, b'b'];
    assert_eq!(wire::parse_tlvs(&unsorted), Err(CtaiError::MalformedHeader));

    // Duplicate tags rejected
    let dup = [0x00, 0x01, 0x00, 0x01, b'a', 0x00, 0x01, 0x00, 0x01, b'b'];
    assert_eq!(wire::parse_tlvs(&dup), Err(CtaiError::MalformedHeader));

    // Unknown critical tag >= 0x8000 rejected
    let critical = [0x80, 0x00, 0x00, 0x01, 0xFF];
    assert_eq!(wire::parse_tlvs(&critical), Err(CtaiError::MalformedHeader));

    // Unsupported version byte rejected with UnsupportedVersion
    let bad_ver = [
        b'C', b'T', b'P', b'Q', 0x02, 0x01, 0x01, 0x01, 0, 0, 0, 1, 0, 0, 0, 0,
    ];
    let mut cur: &[u8] = &bad_ver;
    assert_eq!(
        wire::parse_header::<CtaiSovereignMaxHqc>(&mut cur),
        Err(CtaiError::UnsupportedVersion)
    );

    // Forbidden flag bit2 on 0x04 StreamChunk rejected
    let bad_stream_flag = [
        b'C', b'T', b'P', b'Q', 0x01, 0x04, 0x01, 0x01, 0, 0, 0, 1, 0x00, 0x04, 0, 0,
    ];
    let mut cur2: &[u8] = &bad_stream_flag;
    assert_eq!(
        wire::parse_header::<CtaiSovereignMaxHqc>(&mut cur2),
        Err(CtaiError::MalformedHeader)
    );

    Ok(())
}

fn test_read_exact<'a>(cursor: &mut &'a [u8], len: usize) -> Result<&'a [u8], CtaiError> {
    if cursor.len() < len {
        return Err(CtaiError::MalformedHeader);
    }
    let (head, tail) = cursor.split_at(len);
    *cursor = tail;
    Ok(head)
}

fn test_read_u16_be(cursor: &mut &[u8]) -> Result<u16, CtaiError> {
    let s = test_read_exact(cursor, 2)?;
    let arr: [u8; 2] = s.try_into().map_err(|_| CtaiError::MalformedHeader)?;
    Ok(u16::from_be_bytes(arr))
}

fn test_read_u32_be(cursor: &mut &[u8]) -> Result<u32, CtaiError> {
    let s = test_read_exact(cursor, 4)?;
    let arr: [u8; 4] = s.try_into().map_err(|_| CtaiError::MalformedHeader)?;
    Ok(u32::from_be_bytes(arr))
}

fn test_read_u64_be(cursor: &mut &[u8]) -> Result<u64, CtaiError> {
    let s = test_read_exact(cursor, 8)?;
    let arr: [u8; 8] = s.try_into().map_err(|_| CtaiError::MalformedHeader)?;
    Ok(u64::from_be_bytes(arr))
}

fn forge_signed_multirecip_from_inner<S: EnvelopeSuite>(
    rng: &mut CtaiDrbg<DetEntropy>,
    recipients: &[&ctai_primitives::EncapsulationKey<S>],
    mode: RecipientMode,
    inner_pt: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, CtaiError> {
    use ctai_aead::{seal_detached, wrap_dek};
    use ctai_combiners::{derive_multirecip_kek, encapsulate};
    use ctai_primitives::hash::{Kmac256Hasher, sha3_512};

    let mut min_epoch = u32::MAX;
    for ek in recipients {
        if ek.key_epoch() < min_epoch {
            min_epoch = ek.key_epoch();
        }
    }
    let mut out = Vec::new();
    wire::write_header(
        &mut out,
        wire::EnvelopeType::MultiRecip,
        S::ID,
        min_epoch,
        wire::FLAG_ATTACHED_SIG,
        &[],
    )?;
    let header_dig = sha3_512(&out);

    let mut aead_nonce = vec![0u8; S::AEAD_NONCE_BYTES];
    rng.fill_bytes(&mut aead_nonce)?;
    let mut dek = [0u8; 32];
    rng.fill_bytes(&mut dek)?;

    out.extend_from_slice(&aead_nonce);
    let recip_count = u16::try_from(recipients.len()).map_err(|_| CtaiError::MalformedHeader)?;
    out.extend_from_slice(&recip_count.to_be_bytes());

    for ek in recipients {
        let tag = match mode {
            RecipientMode::Anonymous => [0u8; 16],
            RecipientMode::RoutingHint => {
                let mut kmac = Kmac256Hasher::new(ek.pk_bundle_digest(), b"CTAI-RECIP-ID-v1")?;
                kmac.update(&aead_nonce);
                let mut t = [0u8; 16];
                kmac.finalize(&mut t);
                t
            }
        };
        let (kem_ct, ss) = encapsulate(ek, rng)?;
        let kek = derive_multirecip_kek(&ss, &header_dig, ek, &aead_nonce)?;
        let wrapped = wrap_dek::<S>(&kek, &header_dig, ek.pk_bundle_digest(), &aead_nonce, &dek)?;
        let kem_ct_len = u32::try_from(kem_ct.len()).map_err(|_| CtaiError::MalformedHeader)?;
        out.extend_from_slice(&tag);
        out.extend_from_slice(&kem_ct_len.to_be_bytes());
        out.extend_from_slice(&kem_ct);
        out.extend_from_slice(&wrapped);
    }

    let pt_len = u64::try_from(inner_pt.len()).map_err(|_| CtaiError::MalformedHeader)?;
    out.extend_from_slice(&pt_len.to_be_bytes());
    let a_canon = wire::build_a_canon(&out, aad);
    let (ct, wire_tag) = seal_detached::<S>(&dek, &aead_nonce, &a_canon, inner_pt)?;
    out.extend_from_slice(&ct);
    out.extend_from_slice(&wire_tag);
    Ok(out)
}

#[test]
fn ste_hides_signature_inside_aead_and_blocks_authorship_hijacking() -> Result<(), CtaiError> {
    use ctai_combiners::{SigDomain, sign_message};
    use ctai_primitives::Suite;

    let mut rng = test_rng(91)?;
    let exp = ctai_primitives::ExperimentalSuiteAccess::acknowledge_non_v1_profile();
    let sov = MinimumPolicy::sovereign_max(1, &exp);
    let bob_sk = DecapsulationSeed::<CtaiSovereignMaxFrodo>::from_seed([0x11; 64], 2);
    let bob_ek = keygen_from_seed(&bob_sk)?;
    let alice_sk = SigningSeed::<CtaiSovereignMaxFrodo>::from_seed([0x22; 64], 2);
    let alice_vk = sig_keygen_from_seed(&alice_sk)?;
    let mallory_sk = SigningSeed::<CtaiSovereignMaxFrodo>::from_seed([0x33; 64], 2);
    let mallory_vk = sig_keygen_from_seed(&mallory_sk)?;

    let msg = b"confidential StE payload";
    let aad = b"ste:single-recip";
    let signed_env = seal_envelope(&mut rng, &bob_ek, Some(&alice_sk), msg, aad, &sov)?;

    // Parse outer wire layout: NO trailing cleartext signature allowed outside AEAD
    let mut cur = signed_env.as_slice();
    let header = wire::parse_header::<CtaiSovereignMaxFrodo>(&mut cur)?;
    assert_eq!(header.header_len, 16);
    assert_eq!(header.flags, wire::FLAG_ATTACHED_SIG);
    let kem_ct_len =
        usize::try_from(test_read_u32_be(&mut cur)?).map_err(|_| CtaiError::MalformedHeader)?;
    let _kem_ct = test_read_exact(&mut cur, kem_ct_len)?;
    let _nonce = test_read_exact(&mut cur, CtaiSovereignMaxFrodo::AEAD_NONCE_BYTES)?;
    let ct_len =
        usize::try_from(test_read_u64_be(&mut cur)?).map_err(|_| CtaiError::MalformedHeader)?;
    let _ct = test_read_exact(&mut cur, ct_len)?;
    let _wire_tag = test_read_exact(&mut cur, CtaiSovereignMaxFrodo::WIRE_TAG_BYTES)?;
    assert!(
        cur.is_empty(),
        "signed 0x01 StE envelope must have zero bytes after wire_tag (found {} trailing bytes)",
        cur.len()
    );
    assert_eq!(
        signed_env.len(),
        16 + 4
            + kem_ct_len
            + CtaiSovereignMaxFrodo::AEAD_NONCE_BYTES
            + 8
            + ct_len
            + CtaiSovereignMaxFrodo::WIRE_TAG_BYTES
    );
    assert!(ct_len > msg.len() + 12);

    // EtS authorship hijacking attempt: Mallory tries to append her signature after wire_tag
    let mallory_sig = sign_message(
        &mallory_sk,
        &mallory_vk,
        SigDomain::EnvelopeAttached,
        &[],
        &signed_env,
        &mut rng,
    )?;
    let mut appended = signed_env.clone();
    let msig_len = u32::try_from(mallory_sig.len()).map_err(|_| CtaiError::MalformedHeader)?;
    appended.extend_from_slice(&msig_len.to_be_bytes());
    appended.extend_from_slice(&mallory_sig);
    assert_eq!(
        open_envelope(&bob_sk, Some(&mallory_vk), &appended, aad, &sov),
        Err(CtaiError::MalformedHeader)
    );

    // Stripping/corrupting wire_tag fails AEAD before any signature check
    let mut bad_tag = signed_env.clone();
    if let Some(last) = bad_tag.last_mut() {
        *last ^= 0x01;
    }
    assert_eq!(
        open_envelope(&bob_sk, Some(&alice_vk), &bad_tag, aad, &sov),
        Err(CtaiError::AuthenticationFailed)
    );

    // Passing Mallory's verifying key for Alice's valid envelope MUST fail AuthenticationFailed
    assert_eq!(
        open_envelope(&bob_sk, Some(&mallory_vk), &signed_env, aad, &sov),
        Err(CtaiError::AuthenticationFailed)
    );

    Ok(())
}

#[test]
fn ste_multirecip_defeats_authorized_corecipient_aad_swap_and_recipient_substitution()
-> Result<(), CtaiError> {
    use ctai_aead::{open_detached, unwrap_dek_ct};
    use ctai_combiners::{decapsulate, derive_multirecip_kek};
    use ctai_primitives::Suite;
    use ctai_primitives::hash::sha3_512;

    let mut rng = test_rng(92)?;
    let exp = ctai_primitives::ExperimentalSuiteAccess::acknowledge_non_v1_profile();
    let sov = MinimumPolicy::sovereign_max(1, &exp);

    let charlie_sk = DecapsulationSeed::<CtaiSovereignMaxFrodo>::from_seed([0x41; 64], 3);
    let charlie_ek = keygen_from_seed(&charlie_sk)?;
    let bob_sk = DecapsulationSeed::<CtaiSovereignMaxFrodo>::from_seed([0x42; 64], 3);
    let bob_ek = keygen_from_seed(&bob_sk)?;
    let mallory_sk = DecapsulationSeed::<CtaiSovereignMaxFrodo>::from_seed([0x43; 64], 3);
    let mallory_ek = keygen_from_seed(&mallory_sk)?;

    let alice_sk = SigningSeed::<CtaiSovereignMaxFrodo>::from_seed([0x44; 64], 3);
    let alice_vk = sig_keygen_from_seed(&alice_sk)?;

    let msg = b"authorized recipient transfer order #7";
    let aad_alice = b"tenant:alpha|seq:7";
    let alice_env = seal_multi_recipient(
        &mut rng,
        &[&charlie_ek, &bob_ek],
        RecipientMode::RoutingHint,
        Some(&alice_sk),
        msg,
        aad_alice,
        &sov,
    )?;

    // Legitimate Charlie opens cleanly
    assert_eq!(
        open_multi_recipient(&charlie_sk, Some(&alice_vk), &alice_env, aad_alice, &sov)?.as_slice(),
        msg.as_slice()
    );

    // Malicious co-recipient Bob unwraps the valid DEK and raw StE inner plaintext directly from the wire
    let mut cur = alice_env.as_slice();
    let header = wire::parse_header::<CtaiSovereignMaxFrodo>(&mut cur)?;
    let header_bytes = alice_env
        .get(..header.header_len)
        .ok_or(CtaiError::MalformedHeader)?;
    let header_dig = sha3_512(header_bytes);
    let aead_nonce = test_read_exact(&mut cur, CtaiSovereignMaxFrodo::AEAD_NONCE_BYTES)?;
    let recip_count = usize::from(test_read_u16_be(&mut cur)?);
    assert_eq!(recip_count, 2);

    let mut bob_dek = [0u8; 32];
    let mut bob_found = false;
    for _ in 0..recip_count {
        let _tag = test_read_exact(&mut cur, 16)?;
        let klen =
            usize::try_from(test_read_u32_be(&mut cur)?).map_err(|_| CtaiError::MalformedHeader)?;
        let kct = test_read_exact(&mut cur, klen)?;
        let wdek = test_read_exact(&mut cur, CtaiSovereignMaxFrodo::WRAPPED_DEK_BYTES)?;
        let ss = decapsulate(&bob_sk, &bob_ek, kct)?;
        let kek = derive_multirecip_kek(&ss, &header_dig, &bob_ek, aead_nonce)?;
        let (cand, ok) = unwrap_dek_ct::<CtaiSovereignMaxFrodo>(
            &kek,
            &header_dig,
            bob_ek.pk_bundle_digest(),
            aead_nonce,
            wdek,
        )?;
        if bool::from(ok) {
            bob_dek = *cand;
            bob_found = true;
        }
    }
    assert!(bob_found);

    let ct_len =
        usize::try_from(test_read_u64_be(&mut cur)?).map_err(|_| CtaiError::MalformedHeader)?;
    let prefix_len = alice_env
        .len()
        .checked_sub(cur.len())
        .ok_or(CtaiError::MalformedHeader)?;
    let wire_prefix = alice_env
        .get(..prefix_len)
        .ok_or(CtaiError::MalformedHeader)?;
    let ciphertext = test_read_exact(&mut cur, ct_len)?;
    let wire_tag = test_read_exact(&mut cur, CtaiSovereignMaxFrodo::WIRE_TAG_BYTES)?;
    assert!(
        cur.is_empty(),
        "signed MultiRecip envelope must have zero bytes outside AEAD"
    );

    let a_canon = wire::build_a_canon(wire_prefix, aad_alice);
    let inner_pt = open_detached::<CtaiSovereignMaxFrodo>(
        &bob_dek, aead_nonce, &a_canon, ciphertext, wire_tag,
    )?;

    // Parse StE inner layout: u16be(n) || sorted_digs(64*n) || u64be(|M|) || M || u32be(|sig|) || sig
    let mut inner_cur = inner_pt.as_slice();
    let inner_n = usize::from(test_read_u16_be(&mut inner_cur)?);
    assert_eq!(inner_n, 2);
    let _orig_digs = test_read_exact(&mut inner_cur, 64 * inner_n)?;
    let inner_msg_len = usize::try_from(test_read_u64_be(&mut inner_cur)?)
        .map_err(|_| CtaiError::MalformedHeader)?;
    let inner_msg = test_read_exact(&mut inner_cur, inner_msg_len)?;
    assert_eq!(inner_msg, msg);
    let inner_sig_len = usize::try_from(test_read_u32_be(&mut inner_cur)?)
        .map_err(|_| CtaiError::MalformedHeader)?;
    let alice_sig = test_read_exact(&mut inner_cur, inner_sig_len)?;
    assert!(inner_cur.is_empty());

    // Attack 1: Bob re-seals Alice's exact inner_pt under modified ext_aad -> Charlie MUST reject!
    let forged_aad_swap = forge_signed_multirecip_from_inner(
        &mut rng,
        &[&charlie_ek, &bob_ek],
        RecipientMode::RoutingHint,
        &inner_pt,
        b"tenant:mallory|seq:999",
    )?;
    assert_eq!(
        open_multi_recipient(
            &charlie_sk,
            Some(&alice_vk),
            &forged_aad_swap,
            b"tenant:mallory|seq:999",
            &sov
        ),
        Err(CtaiError::AuthenticationFailed)
    );

    // Attack 2: Bob re-seals (M, sig_alice) under substituted recipient set {Charlie, Mallory} -> Charlie MUST reject!
    let mut sub_digs = [
        *charlie_ek.pk_bundle_digest(),
        *mallory_ek.pk_bundle_digest(),
    ];
    sub_digs.sort_unstable();
    let mut sub_inner = Vec::new();
    sub_inner.extend_from_slice(&2u16.to_be_bytes());
    for d in &sub_digs {
        sub_inner.extend_from_slice(d);
    }
    sub_inner.extend_from_slice(&(msg.len() as u64).to_be_bytes());
    sub_inner.extend_from_slice(msg);
    sub_inner.extend_from_slice(&(alice_sig.len() as u32).to_be_bytes());
    sub_inner.extend_from_slice(alice_sig);

    let forged_recip_swap = forge_signed_multirecip_from_inner(
        &mut rng,
        &[&charlie_ek, &mallory_ek],
        RecipientMode::RoutingHint,
        &sub_inner,
        aad_alice,
    )?;
    assert_eq!(
        open_multi_recipient(
            &charlie_sk,
            Some(&alice_vk),
            &forged_recip_swap,
            aad_alice,
            &sov
        ),
        Err(CtaiError::AuthenticationFailed)
    );

    // Attack 3: Bob re-seals Alice's original inner_pt (n=2) into a 1-slot envelope {Charlie} -> Charlie MUST reject!
    let forged_slot_drop = forge_signed_multirecip_from_inner(
        &mut rng,
        &[&charlie_ek],
        RecipientMode::RoutingHint,
        &inner_pt,
        aad_alice,
    )?;
    assert_eq!(
        open_multi_recipient(
            &charlie_sk,
            Some(&alice_vk),
            &forged_slot_drop,
            aad_alice,
            &sov
        ),
        Err(CtaiError::AuthenticationFailed)
    );

    // Attack 4: Unsorted recipient digests inside StE inner payload -> AuthenticationFailed
    let mut unsorted_digs = [*charlie_ek.pk_bundle_digest(), *bob_ek.pk_bundle_digest()];
    unsorted_digs.sort_unstable();
    unsorted_digs.reverse();
    let mut unsorted_inner = Vec::new();
    unsorted_inner.extend_from_slice(&2u16.to_be_bytes());
    for d in &unsorted_digs {
        unsorted_inner.extend_from_slice(d);
    }
    unsorted_inner.extend_from_slice(&(msg.len() as u64).to_be_bytes());
    unsorted_inner.extend_from_slice(msg);
    unsorted_inner.extend_from_slice(&(alice_sig.len() as u32).to_be_bytes());
    unsorted_inner.extend_from_slice(alice_sig);
    let forged_unsorted = forge_signed_multirecip_from_inner(
        &mut rng,
        &[&charlie_ek, &bob_ek],
        RecipientMode::RoutingHint,
        &unsorted_inner,
        aad_alice,
    )?;
    assert_eq!(
        open_multi_recipient(
            &charlie_sk,
            Some(&alice_vk),
            &forged_unsorted,
            aad_alice,
            &sov
        ),
        Err(CtaiError::AuthenticationFailed)
    );

    // Attack 5: Inner trailing byte after sig_bundle inside AEAD -> AuthenticationFailed
    let mut inner_with_trailer = inner_pt.to_vec();
    inner_with_trailer.push(0x00);
    let forged_inner_trailer = forge_signed_multirecip_from_inner(
        &mut rng,
        &[&charlie_ek, &bob_ek],
        RecipientMode::RoutingHint,
        &inner_with_trailer,
        aad_alice,
    )?;
    assert_eq!(
        open_multi_recipient(
            &charlie_sk,
            Some(&alice_vk),
            &forged_inner_trailer,
            aad_alice,
            &sov
        ),
        Err(CtaiError::AuthenticationFailed)
    );

    // Attack 6: Outsider forwarding with unmodified inner_pt ({Charlie, Bob}, n=2, valid sig_alice)
    // re-sealed into a 2-slot envelope {Charlie, Mallory} -> Mallory MUST fail AuthenticationFailed
    // via `recip_in_set` membership verification in both RoutingHint and Anonymous modes!
    for mode in [RecipientMode::RoutingHint, RecipientMode::Anonymous] {
        let forged_outsider_forward = forge_signed_multirecip_from_inner(
            &mut rng,
            &[&charlie_ek, &mallory_ek],
            mode,
            &inner_pt,
            aad_alice,
        )?;
        assert_eq!(
            open_multi_recipient(
                &mallory_sk,
                Some(&alice_vk),
                &forged_outsider_forward,
                aad_alice,
                &sov
            ),
            Err(CtaiError::AuthenticationFailed)
        );
    }

    Ok(())
}

#[test]
fn multirecip_rejects_mixed_anonymous_and_routing_hint_slots() -> Result<(), CtaiError> {
    use ctai_primitives::Suite;

    let mut rng = test_rng(93)?;
    let exp = ctai_primitives::ExperimentalSuiteAccess::acknowledge_non_v1_profile();
    let sov = MinimumPolicy::sovereign_max(1, &exp);
    let sk1 = DecapsulationSeed::<CtaiSovereignMaxFrodo>::from_seed([0x51; 64], 2);
    let sk2 = DecapsulationSeed::<CtaiSovereignMaxFrodo>::from_seed([0x52; 64], 2);
    let ek1 = keygen_from_seed(&sk1)?;
    let ek2 = keygen_from_seed(&sk2)?;

    let env = seal_multi_recipient(
        &mut rng,
        &[&ek1, &ek2],
        RecipientMode::RoutingHint,
        None,
        b"mixed-mode test",
        b"aad",
        &sov,
    )?;

    // Zero out slot 0's 16-byte routing hint tag while leaving slot 1 non-zero
    let mut mixed = env.clone();
    let slot0_tag_start = 16 + CtaiSovereignMaxFrodo::AEAD_NONCE_BYTES + 2;
    if let Some(tag0) = mixed.get_mut(slot0_tag_start..slot0_tag_start + 16) {
        tag0.fill(0x00);
    }
    assert_eq!(
        open_multi_recipient(&sk2, None, &mixed, b"aad", &sov),
        Err(CtaiError::MalformedHeader)
    );

    // Also reject when slot 0 is non-zero and slot 1 is zeroed
    let mut cur = env.as_slice();
    let _hdr = wire::parse_header::<CtaiSovereignMaxFrodo>(&mut cur)?;
    let _nonce = test_read_exact(&mut cur, CtaiSovereignMaxFrodo::AEAD_NONCE_BYTES)?;
    let _rc = test_read_u16_be(&mut cur)?;
    let _t0 = test_read_exact(&mut cur, 16)?;
    let klen0 =
        usize::try_from(test_read_u32_be(&mut cur)?).map_err(|_| CtaiError::MalformedHeader)?;
    let _kct0 = test_read_exact(&mut cur, klen0)?;
    let _wdek0 = test_read_exact(&mut cur, CtaiSovereignMaxFrodo::WRAPPED_DEK_BYTES)?;
    let slot1_tag_start = env
        .len()
        .checked_sub(cur.len())
        .ok_or(CtaiError::MalformedHeader)?;
    let mut mixed2 = env;
    if let Some(tag1) = mixed2.get_mut(slot1_tag_start..slot1_tag_start + 16) {
        tag1.fill(0x00);
    }
    assert_eq!(
        open_multi_recipient(&sk1, None, &mixed2, b"aad", &sov),
        Err(CtaiError::MalformedHeader)
    );

    Ok(())
}

#[test]
fn multirecip_rejects_duplicate_recipients_even_in_anonymous_mode() -> Result<(), CtaiError> {
    let mut rng = test_rng(94)?;
    let exp = ctai_primitives::ExperimentalSuiteAccess::acknowledge_non_v1_profile();
    let sov = MinimumPolicy::sovereign_max(1, &exp);
    let sk1 = DecapsulationSeed::<CtaiSovereignMaxFrodo>::from_seed([0x61; 64], 2);
    let sk2 = DecapsulationSeed::<CtaiSovereignMaxFrodo>::from_seed([0x62; 64], 2);
    let ek1 = keygen_from_seed(&sk1)?;
    let ek2 = keygen_from_seed(&sk2)?;

    assert_eq!(
        seal_multi_recipient(
            &mut rng,
            &[&ek1, &ek1],
            RecipientMode::Anonymous,
            None,
            b"dup-anon-2",
            b"aad",
            &sov,
        ),
        Err(CtaiError::MalformedHeader)
    );
    assert_eq!(
        seal_multi_recipient(
            &mut rng,
            &[&ek1, &ek2, &ek1],
            RecipientMode::Anonymous,
            None,
            b"dup-anon-3",
            b"aad",
            &sov,
        ),
        Err(CtaiError::MalformedHeader)
    );

    Ok(())
}

#[test]
fn multirecip_anonymous_shuffles_slots_and_runs_unconditional_payload_open() -> Result<(), CtaiError>
{
    use ctai_primitives::Suite;
    use ctai_primitives::hash::Kmac256Hasher;

    let mut rng = test_rng(95)?;
    let exp = ctai_primitives::ExperimentalSuiteAccess::acknowledge_non_v1_profile();
    let sov = MinimumPolicy::sovereign_max(1, &exp);
    let sk1 = DecapsulationSeed::<CtaiSovereignMaxFrodo>::from_seed([0x71; 64], 2);
    let sk2 = DecapsulationSeed::<CtaiSovereignMaxFrodo>::from_seed([0x72; 64], 2);
    let sk3 = DecapsulationSeed::<CtaiSovereignMaxFrodo>::from_seed([0x73; 64], 2);
    let sk4 = DecapsulationSeed::<CtaiSovereignMaxFrodo>::from_seed([0x74; 64], 2);
    let outsider_sk = DecapsulationSeed::<CtaiSovereignMaxFrodo>::from_seed([0x79; 64], 2);
    let ek1 = keygen_from_seed(&sk1)?;
    let ek2 = keygen_from_seed(&sk2)?;
    let ek3 = keygen_from_seed(&sk3)?;
    let ek4 = keygen_from_seed(&sk4)?;
    let sender_sk = SigningSeed::<CtaiSovereignMaxFrodo>::from_seed([0x7A; 64], 2);
    let sender_vk = sig_keygen_from_seed(&sender_sk)?;

    // Signed Anonymous MultiRecip roundtrip across all 4 enrolled recipients + absent outsider
    let anon_signed = seal_multi_recipient(
        &mut rng,
        &[&ek1, &ek2, &ek3, &ek4],
        RecipientMode::Anonymous,
        Some(&sender_sk),
        b"anonymous signed payload",
        b"anon-ste",
        &sov,
    )?;
    for sk in [&sk1, &sk2, &sk3, &sk4] {
        assert_eq!(
            open_multi_recipient(sk, Some(&sender_vk), &anon_signed, b"anon-ste", &sov)?.as_slice(),
            b"anonymous signed payload".as_slice()
        );
    }
    assert_eq!(
        open_multi_recipient(
            &outsider_sk,
            Some(&sender_vk),
            &anon_signed,
            b"anon-ste",
            &sov
        ),
        Err(CtaiError::AuthenticationFailed)
    );

    // Corrupted payload tag returns AuthenticationFailed for BOTH enrolled and absent recipients
    let mut bad_payload = anon_signed.clone();
    if let Some(last) = bad_payload.last_mut() {
        *last ^= 0x01;
    }
    assert_eq!(
        open_multi_recipient(&sk1, Some(&sender_vk), &bad_payload, b"anon-ste", &sov),
        Err(CtaiError::AuthenticationFailed)
    );
    assert_eq!(
        open_multi_recipient(
            &outsider_sk,
            Some(&sender_vk),
            &bad_payload,
            b"anon-ste",
            &sov
        ),
        Err(CtaiError::AuthenticationFailed)
    );

    // Verify Fisher-Yates shuffle varies slot 0 across multiple seals (using RoutingHint tags to observe order)
    let mut saw_non_first_at_slot0 = false;
    for _ in 0..16 {
        let env = seal_multi_recipient(
            &mut rng,
            &[&ek1, &ek2, &ek3, &ek4],
            RecipientMode::RoutingHint,
            None,
            b"shuffle-check",
            b"",
            &sov,
        )?;
        let nonce_start = 16;
        let nonce_end = nonce_start + CtaiSovereignMaxFrodo::AEAD_NONCE_BYTES;
        let aead_nonce = env
            .get(nonce_start..nonce_end)
            .ok_or(CtaiError::MalformedHeader)?;
        let slot0_tag = env
            .get(nonce_end + 2..nonce_end + 18)
            .ok_or(CtaiError::MalformedHeader)?;
        let mut kmac = Kmac256Hasher::new(ek1.pk_bundle_digest(), b"CTAI-RECIP-ID-v1")?;
        kmac.update(aead_nonce);
        let mut ek1_tag = [0u8; 16];
        kmac.finalize(&mut ek1_tag);
        if slot0_tag != ek1_tag {
            saw_non_first_at_slot0 = true;
            break;
        }
    }
    assert!(
        saw_non_first_at_slot0,
        "Fisher-Yates shuffle never moved recipient 0 out of slot 0 in 16 trials"
    );

    Ok(())
}

#[test]
fn unsigned_single_and_multi_recip_rejected_when_expected_sender_pk_supplied()
-> Result<(), CtaiError> {
    let mut rng = test_rng(96)?;
    let exp = ctai_primitives::ExperimentalSuiteAccess::acknowledge_non_v1_profile();
    let sov = MinimumPolicy::sovereign_max(1, &exp);
    assert!(!sov.require_sender_signature);

    let recip1_sk = DecapsulationSeed::<CtaiSovereignMaxFrodo>::from_seed([0x81; 64], 2);
    let recip1_ek = keygen_from_seed(&recip1_sk)?;
    let recip2_sk = DecapsulationSeed::<CtaiSovereignMaxFrodo>::from_seed([0x82; 64], 2);
    let recip2_ek = keygen_from_seed(&recip2_sk)?;
    let sender_sk = SigningSeed::<CtaiSovereignMaxFrodo>::from_seed([0x83; 64], 2);
    let sender_vk = sig_keygen_from_seed(&sender_sk)?;

    // 1. Unsigned 0x01 SingleRecip envelope MUST fail PolicyViolation when expected_sender_pk is Some
    let unsigned_single = seal_envelope(
        &mut rng,
        &recip1_ek,
        None,
        b"forged-unsigned-01",
        b"aad",
        &sov,
    )?;
    assert_eq!(
        open_envelope(&recip1_sk, None, &unsigned_single, b"aad", &sov)?.as_slice(),
        b"forged-unsigned-01".as_slice()
    );
    assert_eq!(
        open_envelope(&recip1_sk, Some(&sender_vk), &unsigned_single, b"aad", &sov),
        Err(CtaiError::PolicyViolation)
    );

    // Also test 0x0201 interop and 0x0301 CNSA default policies (both default require_sender_signature=false)
    let interop = MinimumPolicy::interop_xwing(1, &exp);
    let xw_sk = DecapsulationSeed::<CtaiInteropXWing>::from_seed([0x84; 64], 2);
    let xw_ek = keygen_from_seed(&xw_sk)?;
    let xw_sig_vk =
        sig_keygen_from_seed(&SigningSeed::<CtaiInteropXWing>::from_seed([0x85; 64], 2))?;
    let unsigned_xw = seal_envelope(
        &mut rng,
        &xw_ek,
        None,
        b"forged-unsigned-xw",
        b"aad",
        &interop,
    )?;
    assert_eq!(
        open_envelope(&xw_sk, Some(&xw_sig_vk), &unsigned_xw, b"aad", &interop),
        Err(CtaiError::PolicyViolation)
    );

    let cnsa = MinimumPolicy::cnsa2_strict_opt_in(1, &exp);
    let cnsa_sk = DecapsulationSeed::<Cnsa2Strict>::from_seed([0x86; 64], 2);
    let cnsa_ek = keygen_from_seed(&cnsa_sk)?;
    let cnsa_sig_vk = sig_keygen_from_seed(&SigningSeed::<Cnsa2Strict>::from_seed([0x87; 64], 2))?;
    let unsigned_cnsa = seal_envelope(
        &mut rng,
        &cnsa_ek,
        None,
        b"forged-unsigned-cnsa",
        b"aad",
        &cnsa,
    )?;
    assert_eq!(
        open_envelope(&cnsa_sk, Some(&cnsa_sig_vk), &unsigned_cnsa, b"aad", &cnsa),
        Err(CtaiError::PolicyViolation)
    );

    // 2. Unsigned 0x02 MultiRecip (RoutingHint & Anonymous) MUST fail PolicyViolation when expected_sender_pk is Some
    for mode in [RecipientMode::RoutingHint, RecipientMode::Anonymous] {
        let unsigned_multi = seal_multi_recipient(
            &mut rng,
            &[&recip1_ek, &recip2_ek],
            mode,
            None,
            b"forged-unsigned-02",
            b"aad",
            &sov,
        )?;
        assert_eq!(
            open_multi_recipient(&recip1_sk, None, &unsigned_multi, b"aad", &sov)?.as_slice(),
            b"forged-unsigned-02".as_slice()
        );
        assert_eq!(
            open_multi_recipient(&recip1_sk, Some(&sender_vk), &unsigned_multi, b"aad", &sov),
            Err(CtaiError::PolicyViolation)
        );
    }

    Ok(())
}

#[test]
fn compute_recip_set_digest_rejects_empty_and_over_max_recipients() -> Result<(), CtaiError> {
    assert_eq!(
        wire::compute_recip_set_digest(&[]),
        Err(CtaiError::MalformedHeader)
    );
    let over_max = [[0xAA; 64]; ctai_envelope::MAX_RECIPIENTS + 1];
    assert_eq!(
        wire::compute_recip_set_digest(&over_max),
        Err(CtaiError::MalformedHeader)
    );
    let valid = [[0x11; 64], [0x22; 64]];
    let dig = wire::compute_recip_set_digest(&valid)?;
    assert_ne!(dig, [0u8; 64]);
    Ok(())
}

#[test]
fn stream_rejects_require_sender_signature_policy_immediately() -> Result<(), CtaiError> {
    let mut rng = test_rng(97)?;
    let exp = ctai_primitives::ExperimentalSuiteAccess::acknowledge_non_v1_profile();
    let sig_pol = MinimumPolicy::sovereign_max(1, &exp).with_require_sender_signature(true);

    let sk = DecapsulationSeed::<CtaiSovereignMaxFrodo>::from_seed([0x91; 64], 2);
    let ek = keygen_from_seed(&sk)?;

    assert!(matches!(
        StreamSealer::new(&mut rng, &ek, b"stream-aad", &sig_pol),
        Err(CtaiError::PolicyViolation)
    ));
    assert!(matches!(
        StreamOpener::new(&sk, b"stream-aad".to_vec(), sig_pol),
        Err(CtaiError::PolicyViolation)
    ));

    let cnsa_sig_pol =
        MinimumPolicy::cnsa2_strict_opt_in(1, &exp).with_require_sender_signature(true);
    let cnsa_sk = DecapsulationSeed::<Cnsa2Strict>::from_seed([0x92; 64], 2);
    let cnsa_ek = keygen_from_seed(&cnsa_sk)?;
    assert!(matches!(
        StreamSealer::new(&mut rng, &cnsa_ek, b"stream-aad", &cnsa_sig_pol),
        Err(CtaiError::PolicyViolation)
    ));
    assert!(matches!(
        StreamOpener::new(&cnsa_sk, b"stream-aad".to_vec(), cnsa_sig_pol),
        Err(CtaiError::PolicyViolation)
    ));

    Ok(())
}

#[test]
fn stream_cnsa2_rejects_oversized_chunk_before_encryption_and_never_reuses_nonces()
-> Result<(), CtaiError> {
    use ctai_primitives::Suite;

    struct PanicOnCallRng;
    impl CtaiRng for PanicOnCallRng {
        fn fill_bytes(&mut self, _dest: &mut [u8]) -> Result<(), CtaiError> {
            Err(CtaiError::EntropyFailure)
        }
    }

    let mut rng = test_rng(98)?;
    let sk = DecapsulationSeed::<Cnsa2Strict>::from_seed([0x93; 64], 2);
    let ek = keygen_from_seed(&sk)?;

    // Exact seq=0 wire overhead for Cnsa2Strict:
    // 16 (header) + 16 (stream_id) + 8 (seq) + 1 (is_final) + 4 + 1576 (kem_ct_wire)
    // + 12 (nonce) + 8 (pt_len) + 16 (GCM tag) = 1657 bytes.
    let exp = ctai_primitives::ExperimentalSuiteAccess::acknowledge_non_v1_profile();
    let cnsa_capped_pol = MinimumPolicy::cnsa2_strict_opt_in(1, &exp).with_max_envelope_bytes(1700);
    let mut sealer = StreamSealer::new(&mut rng, &ek, b"cnsa-cap", &cnsa_capped_pol)?;

    // 44 B plaintext -> 1657 + 44 = 1701 > 1700: rejected BEFORE encryption
    assert_eq!(
        sealer.seal_chunk(&mut rng, &[0xAAu8; 44], false),
        Err(CtaiError::MalformedHeader)
    );
    // Exact boundary 43 B -> 1657 + 43 = 1700 <= 1700: succeeds cleanly at seq = 0
    let c0 = sealer.seal_chunk(&mut rng, &[0xBBu8; 43], false)?;
    assert_eq!(c0.len(), 1700);

    // Chunk 1 has no kem_ct -> overhead is 77 bytes.
    // 1624 B plaintext -> 77 + 1624 = 1701 > 1700: rejected BEFORE encryption
    assert_eq!(
        sealer.seal_chunk(&mut rng, &[0xCCu8; 1624], true),
        Err(CtaiError::MalformedHeader)
    );
    let c1 = sealer.seal_chunk(&mut rng, &[0xDDu8; 32], true)?;

    // Verify chunk 0 and chunk 1 use distinct AES-256-GCM nonces and decrypt cleanly
    let mut cur0 = c0.as_slice();
    let _hdr0 = wire::parse_header::<Cnsa2Strict>(&mut cur0)?;
    let _sid0 = test_read_exact(&mut cur0, 16)?;
    assert_eq!(test_read_u64_be(&mut cur0)?, 0);
    let _fin0 = test_read_exact(&mut cur0, 1)?;
    let klen0 =
        usize::try_from(test_read_u32_be(&mut cur0)?).map_err(|_| CtaiError::MalformedHeader)?;
    let _kct0 = test_read_exact(&mut cur0, klen0)?;
    let nonce0 = test_read_exact(&mut cur0, Cnsa2Strict::AEAD_NONCE_BYTES)?;

    let mut cur1 = c1.as_slice();
    let _hdr1 = wire::parse_header::<Cnsa2Strict>(&mut cur1)?;
    let _sid1 = test_read_exact(&mut cur1, 16)?;
    assert_eq!(test_read_u64_be(&mut cur1)?, 1);
    let _fin1 = test_read_exact(&mut cur1, 1)?;
    let nonce1 = test_read_exact(&mut cur1, Cnsa2Strict::AEAD_NONCE_BYTES)?;
    assert_ne!(nonce0, nonce1);

    let mut opener = StreamOpener::new(&sk, b"cnsa-cap".to_vec(), cnsa_capped_pol)?;
    assert_eq!(opener.open_chunk(&c0)?.as_slice(), &[0xBBu8; 43]);
    assert_eq!(opener.open_chunk(&c1)?.as_slice(), &[0xDDu8; 32]);
    opener.finish()?;

    // Also prove MRAE suites reject oversized chunks BEFORE drawing from `rng`
    let frodo_sk = DecapsulationSeed::<CtaiSovereignMaxFrodo>::from_seed([0x94; 64], 2);
    let frodo_ek = keygen_from_seed(&frodo_sk)?;
    let frodo_cap = MinimumPolicy::sovereign_max(1, &exp).with_max_envelope_bytes(128);
    let mut frodo_sealer = StreamSealer::new(&mut rng, &frodo_ek, b"frodo-cap", &frodo_cap)?;
    let mut fail_rng = PanicOnCallRng;
    assert_eq!(
        frodo_sealer.seal_chunk(&mut fail_rng, b"too-large", true),
        Err(CtaiError::MalformedHeader)
    );

    Ok(())
}
