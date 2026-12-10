//! KATs, BUFF security tests (`EO` / `MBS` / `NR`), rate-aligned `CTAI-KEM-COMB-v2`
//! validation & implicit-rejection tests, and locked golden `SHA3-512` determinism parity
//! across default and `portable-scalar` builds.

use ctai_combiners::buff_v2::{
    BUFF_MAX_SIG_BUNDLE_BYTES, BUFF_SANDWICH_MAGIC, BUFF_TAG_BYTES, KEM_COMB_V2_DOMAIN,
    KEM_COMB_V2_RATE_BYTES, buff_sign_prepared, buff_sign_prepared_fault_hardened, buff_verify,
    buff_verify_fault_hardened, combine_kem_v2, decapsulate_kem_v2_expanded, encapsulate_kem_v2,
};
use ctai_combiners::kem_combiner::{ExpandedDecapsulationKey, HybridKemSuite};
use ctai_combiners::sig_combiner::{
    CompositeSigSuite, MAX_SIG_CONTEXT_BYTES, PreparedSigningKey, SigDomain, sign_message_prepared,
    verify_message,
};
use ctai_primitives::drbg::{CtaiDrbg, EntropySource};
use ctai_primitives::hash::{kmac256, sha3_512};
use ctai_primitives::turbo_hash::{TURBOSHAKE_DEFAULT_DOMAIN, TurboShake256Hasher};
use ctai_primitives::{
    AlgId, CtaiError, CtaiInteropXWing, CtaiSovereignMaxFrodo, CtaiSovereignTurboMrae,
    DecapsulationSeed, SigningSeed, SuiteId, VerifyingKey,
};

struct TestEntropy(u8);
impl EntropySource for TestEntropy {
    fn fill_entropy(&mut self, dest: &mut [u8]) -> Result<(), CtaiError> {
        for (i, b) in dest.iter_mut().enumerate() {
            *b = self.0.wrapping_add(i as u8).wrapping_mul(29);
        }
        self.0 = self.0.wrapping_add(17);
        Ok(())
    }
}

fn deterministic_rng(tag: u8) -> CtaiDrbg<TestEntropy> {
    let mut seed = [0u8; 64];
    for (i, b) in seed.iter_mut().enumerate() {
        *b = tag.wrapping_add((i as u8).wrapping_mul(7));
    }
    let mut pers = [0u8; 32];
    for (i, b) in pers.iter_mut().enumerate() {
        *b = tag.wrapping_mul(3).wrapping_add(i as u8);
    }
    CtaiDrbg::from_deterministic_seeds(seed, pers, TestEntropy(tag))
}

type BuffRefComponents = ([u8; 64], [u8; 64], [u8; BUFF_TAG_BYTES]);

fn ref_buff_components<S: CompositeSigSuite>(
    vk: &VerifyingKey<S>,
    domain: SigDomain,
    ctx: &[u8],
    message: &[u8],
    sig_bundle: &[u8],
) -> Result<BuffRefComponents, CtaiError> {
    let vk_wire = vk.as_wire_bytes();
    let vk_len = u32::try_from(vk_wire.len()).map_err(|_| CtaiError::InvalidKeyLength)?;
    let mut vk_in = Vec::new();
    vk_in.extend_from_slice(b"CTAI-BUFF-VK-v1\0");
    vk_in.extend_from_slice(&S::ID.to_be_bytes());
    vk_in.extend_from_slice(&vk.key_epoch().to_be_bytes());
    vk_in.extend_from_slice(&vk_len.to_be_bytes());
    vk_in.extend_from_slice(vk_wire);
    let h_vk = sha3_512(&vk_in);

    let domain_tag = match domain {
        SigDomain::EnvelopeAttached => 0x01u8,
        SigDomain::SignedContainer => 0x03u8,
        SigDomain::RawDetached => 0x05u8,
        SigDomain::MerkleBatch => 0x07u8,
        SigDomain::BuffSandwich => 0x09u8,
    };
    let ctx_len = u16::try_from(ctx.len()).map_err(|_| CtaiError::InvalidKeyLength)?;
    let msg_len = u64::try_from(message.len()).map_err(|_| CtaiError::MalformedHeader)?;
    let mut msg_in = Vec::new();
    msg_in.extend_from_slice(b"CTAI-BUFF-MSG-v1\0");
    msg_in.extend_from_slice(&h_vk);
    msg_in.push(domain_tag);
    msg_in.extend_from_slice(&ctx_len.to_be_bytes());
    msg_in.extend_from_slice(ctx);
    msg_in.extend_from_slice(&msg_len.to_be_bytes());
    msg_in.extend_from_slice(message);
    let h_msg = sha3_512(&msg_in);

    let sig_len = u32::try_from(sig_bundle.len()).map_err(|_| CtaiError::InvalidKeyLength)?;
    let (vk_key, vk_suffix) = h_vk.split_at(32);
    let mut mac_in = Vec::new();
    mac_in.extend_from_slice(vk_suffix);
    mac_in.extend_from_slice(&h_msg);
    mac_in.extend_from_slice(&sig_len.to_be_bytes());
    mac_in.extend_from_slice(sig_bundle);
    let mut mac = [0u8; BUFF_TAG_BYTES];
    kmac256(vk_key, &mac_in, b"CTAI-BUFF-MAC-v1", &mut mac)?;
    Ok((h_vk, h_msg, mac))
}

fn check_buff_suite_roundtrip_and_security<S: CompositeSigSuite>(
    seed_byte: u8,
) -> Result<(), CtaiError> {
    let epoch = 9u32;
    let seed = SigningSeed::<S>::from_seed([seed_byte; 64], epoch);
    let sk = PreparedSigningKey::<S>::from_seed(&seed)?;
    let vk = sk.verifying_key();

    let ctx = b"a\x00b";
    let msg = b"CTQC Sandwich BUFF message payload";

    let mut rng_std = deterministic_rng(seed_byte);
    let mut rng_hard = deterministic_rng(seed_byte);

    let sig_std = buff_sign_prepared(&sk, SigDomain::RawDetached, ctx, msg, &mut rng_std)?;
    let sig_hard =
        buff_sign_prepared_fault_hardened(&sk, SigDomain::RawDetached, ctx, msg, &mut rng_hard)?;
    assert_eq!(sig_std, sig_hard);

    // Wire framing and independent reference KMAC256 verification.
    let header_len = BUFF_SANDWICH_MAGIC.len() + 2 + 4 + 4;
    assert!(sig_std.len() > header_len + BUFF_TAG_BYTES);
    assert_eq!(
        sig_std.get(..BUFF_SANDWICH_MAGIC.len()),
        Some(BUFF_SANDWICH_MAGIC.as_slice())
    );
    assert_eq!(
        sig_std.get(BUFF_SANDWICH_MAGIC.len()..BUFF_SANDWICH_MAGIC.len() + 2),
        Some(S::ID.to_be_bytes().as_slice())
    );
    assert_eq!(
        sig_std.get(BUFF_SANDWICH_MAGIC.len() + 2..BUFF_SANDWICH_MAGIC.len() + 6),
        Some(epoch.to_be_bytes().as_slice())
    );
    let sig_bundle_end = sig_std
        .len()
        .checked_sub(BUFF_TAG_BYTES)
        .ok_or(CtaiError::MalformedHeader)?;
    let sig_bundle = sig_std
        .get(header_len..sig_bundle_end)
        .ok_or(CtaiError::MalformedHeader)?;
    let wire_mac = sig_std
        .get(sig_bundle_end..)
        .ok_or(CtaiError::MalformedHeader)?;
    let (_, _, ref_mac) = ref_buff_components(vk, SigDomain::RawDetached, ctx, msg, sig_bundle)?;
    assert_eq!(wire_mac, ref_mac.as_slice());

    // Valid standard and fault-hardened verification.
    assert_eq!(
        buff_verify(vk, SigDomain::RawDetached, ctx, msg, &sig_std),
        Ok(())
    );
    assert_eq!(
        buff_verify_fault_hardened(vk, SigDomain::RawDetached, ctx, msg, &sig_std),
        Ok(())
    );

    // Empty message & empty context roundtrip.
    let sig_empty = buff_sign_prepared(&sk, SigDomain::SignedContainer, b"", b"", &mut rng_std)?;
    assert_eq!(
        buff_verify(vk, SigDomain::SignedContainer, b"", b"", &sig_empty),
        Ok(())
    );
    assert_eq!(
        buff_verify_fault_hardened(vk, SigDomain::SignedContainer, b"", b"", &sig_empty),
        Ok(())
    );

    // Over-length context rejected on both sign and verify.
    let over_ctx = [0x5Au8; MAX_SIG_CONTEXT_BYTES + 1];
    assert_eq!(
        buff_sign_prepared(&sk, SigDomain::RawDetached, &over_ctx, msg, &mut rng_std),
        Err(CtaiError::InvalidKeyLength)
    );
    assert_eq!(
        buff_verify(vk, SigDomain::RawDetached, &over_ctx, msg, &sig_std),
        Err(CtaiError::AuthenticationFailed)
    );

    // Exclusive Ownership (EO): wrong verifying key fails cleanly.
    let other_seed = SigningSeed::<S>::from_seed([seed_byte ^ 0xFF; 64], epoch);
    let other_sk = PreparedSigningKey::<S>::from_seed(&other_seed)?;
    let other_vk = other_sk.verifying_key();
    assert_eq!(
        buff_verify(other_vk, SigDomain::RawDetached, ctx, msg, &sig_std),
        Err(CtaiError::AuthenticationFailed)
    );
    assert_eq!(
        buff_verify_fault_hardened(other_vk, SigDomain::RawDetached, ctx, msg, &sig_std),
        Err(CtaiError::AuthenticationFailed)
    );

    // EO + NR forgery attempt: re-MAC valid sig_bundle under other_vk -> MUST still fail!
    let (_, _, forged_vk_mac) =
        ref_buff_components(other_vk, SigDomain::RawDetached, ctx, msg, sig_bundle)?;
    let mut forged_vk_wire = Vec::with_capacity(sig_std.len());
    forged_vk_wire.extend_from_slice(
        sig_std
            .get(..sig_bundle_end)
            .ok_or(CtaiError::MalformedHeader)?,
    );
    forged_vk_wire.extend_from_slice(&forged_vk_mac);
    assert_eq!(
        buff_verify(other_vk, SigDomain::RawDetached, ctx, msg, &forged_vk_wire),
        Err(CtaiError::AuthenticationFailed)
    );

    // Wrong epoch verifying key fails cleanly.
    let epoch2_seed = SigningSeed::<S>::from_seed([seed_byte; 64], epoch + 1);
    let epoch2_sk = PreparedSigningKey::<S>::from_seed(&epoch2_seed)?;
    assert_eq!(
        buff_verify(
            epoch2_sk.verifying_key(),
            SigDomain::RawDetached,
            ctx,
            msg,
            &sig_std
        ),
        Err(CtaiError::AuthenticationFailed)
    );

    // Patched epoch in BUFF wire header -> reject.
    let mut bad_epoch_wire = sig_std.clone();
    if let Some(slot) =
        bad_epoch_wire.get_mut(BUFF_SANDWICH_MAGIC.len() + 2..BUFF_SANDWICH_MAGIC.len() + 6)
    {
        slot.copy_from_slice(&(epoch + 1).to_be_bytes());
    }
    assert_eq!(
        buff_verify(vk, SigDomain::RawDetached, ctx, msg, &bad_epoch_wire),
        Err(CtaiError::AuthenticationFailed)
    );

    // Wrong domain fails cleanly.
    for other_domain in [
        SigDomain::EnvelopeAttached,
        SigDomain::SignedContainer,
        SigDomain::MerkleBatch,
    ] {
        assert_eq!(
            buff_verify(vk, other_domain, ctx, msg, &sig_std),
            Err(CtaiError::AuthenticationFailed)
        );
    }

    // Wrong context including embedded NUL bytes (`b"a\x00b"` vs `b"a\x00c"`, `b"a\x00"`, `b"a"`).
    for other_ctx in [
        b"a\x00c".as_slice(),
        b"a\x00".as_slice(),
        b"a".as_slice(),
        b"a\x00b\x00".as_slice(),
        b"".as_slice(),
    ] {
        assert_eq!(
            buff_verify(vk, SigDomain::RawDetached, other_ctx, msg, &sig_std),
            Err(CtaiError::AuthenticationFailed)
        );
    }

    // Message-Bound Signatures (MBS): wrong message + forged outer MAC over valid sig_bundle.
    let wrong_msg = b"CTQC Sandwich BUFF message payloae";
    assert_eq!(
        buff_verify(vk, SigDomain::RawDetached, ctx, wrong_msg, &sig_std),
        Err(CtaiError::AuthenticationFailed)
    );
    let (_, _, forged_msg_mac) =
        ref_buff_components(vk, SigDomain::RawDetached, ctx, wrong_msg, sig_bundle)?;
    let mut forged_msg_wire = Vec::with_capacity(sig_std.len());
    forged_msg_wire.extend_from_slice(
        sig_std
            .get(..sig_bundle_end)
            .ok_or(CtaiError::MalformedHeader)?,
    );
    forged_msg_wire.extend_from_slice(&forged_msg_mac);
    assert_eq!(
        buff_verify(vk, SigDomain::RawDetached, ctx, wrong_msg, &forged_msg_wire),
        Err(CtaiError::AuthenticationFailed)
    );

    // 1-bit flip in magic header -> reject.
    let mut bad_magic = sig_std.clone();
    if let Some(b) = bad_magic.first_mut() {
        *b ^= 0x01;
    }
    assert_eq!(
        buff_verify(vk, SigDomain::RawDetached, ctx, msg, &bad_magic),
        Err(CtaiError::AuthenticationFailed)
    );

    // 1-bit flip in sig_bundle (start & end of bundle) -> reject.
    let mut bad_sig_start = sig_std.clone();
    if let Some(b) = bad_sig_start.get_mut(header_len) {
        *b ^= 0x01;
    }
    assert_eq!(
        buff_verify(vk, SigDomain::RawDetached, ctx, msg, &bad_sig_start),
        Err(CtaiError::AuthenticationFailed)
    );
    let mut bad_sig_end = sig_std.clone();
    if let Some(b) = bad_sig_end.get_mut(sig_bundle_end - 1) {
        *b ^= 0x80;
    }
    assert_eq!(
        buff_verify_fault_hardened(vk, SigDomain::RawDetached, ctx, msg, &bad_sig_end),
        Err(CtaiError::AuthenticationFailed)
    );

    // 1-bit flip in buff_mac (first & last byte) -> reject.
    let mut bad_mac_first = sig_std.clone();
    if let Some(b) = bad_mac_first.get_mut(sig_bundle_end) {
        *b ^= 0x01;
    }
    assert_eq!(
        buff_verify(vk, SigDomain::RawDetached, ctx, msg, &bad_mac_first),
        Err(CtaiError::AuthenticationFailed)
    );
    let mut bad_mac_last = sig_std.clone();
    if let Some(b) = bad_mac_last.last_mut() {
        *b ^= 0x40;
    }
    assert_eq!(
        buff_verify_fault_hardened(vk, SigDomain::RawDetached, ctx, msg, &bad_mac_last),
        Err(CtaiError::AuthenticationFailed)
    );

    // Truncated and trailing-byte wires -> reject.
    assert_eq!(
        buff_verify(vk, SigDomain::RawDetached, ctx, msg, b""),
        Err(CtaiError::AuthenticationFailed)
    );
    if let Some(trunc) = sig_std.get(..sig_std.len() - 1) {
        assert_eq!(
            buff_verify(vk, SigDomain::RawDetached, ctx, msg, trunc),
            Err(CtaiError::AuthenticationFailed)
        );
    }
    let mut trailing = sig_std.clone();
    trailing.push(0x00);
    assert_eq!(
        buff_verify(vk, SigDomain::RawDetached, ctx, msg, &trailing),
        Err(CtaiError::AuthenticationFailed)
    );

    // Zero sig_len and over-cap sig_len -> reject.
    let mut zero_len_wire = Vec::new();
    zero_len_wire.extend_from_slice(BUFF_SANDWICH_MAGIC);
    zero_len_wire.extend_from_slice(&S::ID.to_be_bytes());
    zero_len_wire.extend_from_slice(&epoch.to_be_bytes());
    zero_len_wire.extend_from_slice(&0u32.to_be_bytes());
    zero_len_wire.extend_from_slice(&[0u8; BUFF_TAG_BYTES]);
    assert_eq!(
        buff_verify(vk, SigDomain::RawDetached, ctx, msg, &zero_len_wire),
        Err(CtaiError::AuthenticationFailed)
    );

    let mut huge_len_wire = Vec::new();
    huge_len_wire.extend_from_slice(BUFF_SANDWICH_MAGIC);
    huge_len_wire.extend_from_slice(&S::ID.to_be_bytes());
    huge_len_wire.extend_from_slice(&epoch.to_be_bytes());
    huge_len_wire.extend_from_slice(&((BUFF_MAX_SIG_BUNDLE_BYTES + 1) as u32).to_be_bytes());
    huge_len_wire.extend_from_slice(&[0u8; BUFF_TAG_BYTES]);
    assert_eq!(
        buff_verify(vk, SigDomain::RawDetached, ctx, msg, &huge_len_wire),
        Err(CtaiError::AuthenticationFailed)
    );

    Ok(())
}

#[test]
fn buff_sandwich_roundtrip_and_eo_mbs_nr_security_across_suites() -> Result<(), CtaiError> {
    check_buff_suite_roundtrip_and_security::<CtaiSovereignMaxFrodo>(0x12)?;
    check_buff_suite_roundtrip_and_security::<CtaiInteropXWing>(0x21)?;
    check_buff_suite_roundtrip_and_security::<CtaiSovereignTurboMrae>(0x34)?;

    // Cross-suite rejection: 0x0102 BUFF signature rejected by 0x0112 and 0x0201 verifiers.
    let seed_0102 = SigningSeed::<CtaiSovereignMaxFrodo>::from_seed([0x55u8; 64], 4);
    let sk_0102 = PreparedSigningKey::<CtaiSovereignMaxFrodo>::from_seed(&seed_0102)?;
    let mut rng = deterministic_rng(0x55);
    let sig_0102 = buff_sign_prepared(
        &sk_0102,
        SigDomain::RawDetached,
        b"ctx",
        b"cross-suite",
        &mut rng,
    )?;

    let seed_0112 = SigningSeed::<CtaiSovereignTurboMrae>::from_seed([0x55u8; 64], 4);
    let sk_0112 = PreparedSigningKey::<CtaiSovereignTurboMrae>::from_seed(&seed_0112)?;
    assert_eq!(
        buff_verify(
            sk_0112.verifying_key(),
            SigDomain::RawDetached,
            b"ctx",
            b"cross-suite",
            &sig_0102,
        ),
        Err(CtaiError::AuthenticationFailed)
    );

    let seed_0201 = SigningSeed::<CtaiInteropXWing>::from_seed([0x55u8; 64], 4);
    let sk_0201 = PreparedSigningKey::<CtaiInteropXWing>::from_seed(&seed_0201)?;
    assert_eq!(
        buff_verify(
            sk_0201.verifying_key(),
            SigDomain::RawDetached,
            b"ctx",
            b"cross-suite",
            &sig_0102,
        ),
        Err(CtaiError::AuthenticationFailed)
    );

    Ok(())
}

#[test]
fn kem_comb_v2_rate_alignment_validation_and_sensitivity() -> Result<(), CtaiError> {
    assert_eq!(KEM_COMB_V2_RATE_BYTES, 136);
    assert_eq!(KEM_COMB_V2_DOMAIN, b"CTAI-KEM-COMB-v2\0");

    let ss0 = [0x11u8; 56];
    let ss1 = [0x22u8; 32];
    let ss2 = [0x33u8; 32];
    let ct0 = [0x44u8; 56];
    let ct1 = [0x55u8; 64];
    let ct2 = [0x66u8; 96];
    let pk0 = [0x77u8; 64];
    let pk1 = [0x88u8; 64];
    let pk2 = [0x99u8; 64];

    let secrets = [
        (AlgId::X448, ss0.as_slice()),
        (AlgId::MlKem1024, ss1.as_slice()),
        (AlgId::FrodoKem1344Shake, ss2.as_slice()),
    ];
    let cts = [
        (AlgId::X448, ct0.as_slice()),
        (AlgId::MlKem1024, ct1.as_slice()),
        (AlgId::FrodoKem1344Shake, ct2.as_slice()),
    ];
    let pks = [
        (AlgId::X448, pk0),
        (AlgId::MlKem1024, pk1),
        (AlgId::FrodoKem1344Shake, pk2),
    ];

    let base = combine_kem_v2(SuiteId::CtaiSovereignMaxFrodo, 7, &secrets, &cts, &pks)?;

    // Independent rate-aligned 136-byte block reconstruction must match bit-for-bit.
    let mut ref_sponge = TurboShake256Hasher::new();
    let mut blk = [0u8; 136];
    blk.get_mut(..17)
        .ok_or(CtaiError::MalformedHeader)?
        .copy_from_slice(KEM_COMB_V2_DOMAIN);
    blk.get_mut(17..19)
        .ok_or(CtaiError::MalformedHeader)?
        .copy_from_slice(&SuiteId::CtaiSovereignMaxFrodo.to_be_bytes());
    blk.get_mut(19..23)
        .ok_or(CtaiError::MalformedHeader)?
        .copy_from_slice(&7u32.to_be_bytes());
    if let Some(b) = blk.get_mut(23) {
        *b = 3u8;
    }
    ref_sponge.update(&blk);

    for (alg, ss) in secrets {
        let mut sblk = [0u8; 136];
        sblk.get_mut(..2)
            .ok_or(CtaiError::MalformedHeader)?
            .copy_from_slice(&alg.to_be_bytes());
        sblk.get_mut(2..4)
            .ok_or(CtaiError::MalformedHeader)?
            .copy_from_slice(&(ss.len() as u16).to_be_bytes());
        sblk.get_mut(4..4 + ss.len())
            .ok_or(CtaiError::MalformedHeader)?
            .copy_from_slice(ss);
        ref_sponge.update(&sblk);
    }

    let mut tr_hdr = [0u8; 136];
    tr_hdr
        .get_mut(..15)
        .ok_or(CtaiError::MalformedHeader)?
        .copy_from_slice(b"CTAI-KEM-V2-TR\0");
    if let Some(b) = tr_hdr.get_mut(15) {
        *b = 3u8;
    }
    ref_sponge.update(&tr_hdr);

    for ((alg, ct), (_, pk_dig)) in cts.iter().zip(pks.iter()) {
        let mut tblk = [0u8; 136];
        tblk.get_mut(..2)
            .ok_or(CtaiError::MalformedHeader)?
            .copy_from_slice(&alg.to_be_bytes());
        tblk.get_mut(2..6)
            .ok_or(CtaiError::MalformedHeader)?
            .copy_from_slice(&(ct.len() as u32).to_be_bytes());
        tblk.get_mut(6..70)
            .ok_or(CtaiError::MalformedHeader)?
            .copy_from_slice(&sha3_512(ct));
        tblk.get_mut(70..134)
            .ok_or(CtaiError::MalformedHeader)?
            .copy_from_slice(pk_dig);
        ref_sponge.update(&tblk);
    }
    let mut ref_out = [0u8; 64];
    ref_sponge.finalize_xof(TURBOSHAKE_DEFAULT_DOMAIN, &mut ref_out)?;
    assert_eq!(base.as_bytes(), &ref_out);

    // Validation bounds: 0 components, >4 components, mismatched lengths, AlgId mismatch, >128 B secret.
    assert!(matches!(
        combine_kem_v2(SuiteId::CtaiSovereignMaxFrodo, 7, &[], &[], &[]),
        Err(CtaiError::InvalidKeyLength)
    ));
    let five_s = [(AlgId::MlKem1024, ss1.as_slice()); 5];
    let five_c = [(AlgId::MlKem1024, ct1.as_slice()); 5];
    let five_p = [(AlgId::MlKem1024, pk1); 5];
    assert!(matches!(
        combine_kem_v2(SuiteId::CtaiSovereignMaxFrodo, 7, &five_s, &five_c, &five_p),
        Err(CtaiError::InvalidKeyLength)
    ));
    assert!(matches!(
        combine_kem_v2(
            SuiteId::CtaiSovereignMaxFrodo,
            7,
            &secrets,
            cts.get(..2).ok_or(CtaiError::MalformedHeader)?,
            &pks
        ),
        Err(CtaiError::InvalidKeyLength)
    ));
    assert!(matches!(
        combine_kem_v2(
            SuiteId::CtaiSovereignMaxFrodo,
            7,
            &secrets,
            &cts,
            pks.get(..2).ok_or(CtaiError::MalformedHeader)?
        ),
        Err(CtaiError::InvalidKeyLength)
    ));

    // Exact 128 B secret succeeds; 129 B secret and empty secret fail.
    let ss_128 = [0xAAu8; 128];
    let ss_129 = [0xAAu8; 129];
    assert!(
        combine_kem_v2(
            SuiteId::Cnsa2Strict,
            1,
            &[(AlgId::MlKem1024, ss_128.as_slice())],
            &[(AlgId::MlKem1024, ct1.as_slice())],
            &[(AlgId::MlKem1024, pk1)],
        )
        .is_ok()
    );
    assert!(matches!(
        combine_kem_v2(
            SuiteId::Cnsa2Strict,
            1,
            &[(AlgId::MlKem1024, ss_129.as_slice())],
            &[(AlgId::MlKem1024, ct1.as_slice())],
            &[(AlgId::MlKem1024, pk1)],
        ),
        Err(CtaiError::InvalidKeyLength)
    ));
    assert!(matches!(
        combine_kem_v2(
            SuiteId::Cnsa2Strict,
            1,
            &[(AlgId::MlKem1024, b"".as_slice())],
            &[(AlgId::MlKem1024, ct1.as_slice())],
            &[(AlgId::MlKem1024, pk1)],
        ),
        Err(CtaiError::InvalidKeyLength)
    ));
    assert!(matches!(
        combine_kem_v2(
            SuiteId::Cnsa2Strict,
            1,
            &[(AlgId::MlKem1024, ss1.as_slice())],
            &[(AlgId::MlKem1024, b"".as_slice())],
            &[(AlgId::MlKem1024, pk1)],
        ),
        Err(CtaiError::InvalidKeyLength)
    ));
    assert!(matches!(
        combine_kem_v2(
            SuiteId::Cnsa2Strict,
            1,
            &[(AlgId::MlKem1024, ss1.as_slice())],
            &[(AlgId::MlKem768, ct1.as_slice())],
            &[(AlgId::MlKem1024, pk1)],
        ),
        Err(CtaiError::MalformedHeader)
    ));

    // Exact 4-component upper bound succeeds.
    let four_s = [
        (AlgId::X448, ss0.as_slice()),
        (AlgId::MlKem1024, ss1.as_slice()),
        (AlgId::FrodoKem1344Shake, ss2.as_slice()),
        (AlgId::Hqc256, ss1.as_slice()),
    ];
    let four_c = [
        (AlgId::X448, ct0.as_slice()),
        (AlgId::MlKem1024, ct1.as_slice()),
        (AlgId::FrodoKem1344Shake, ct2.as_slice()),
        (AlgId::Hqc256, ct1.as_slice()),
    ];
    let four_p = [
        (AlgId::X448, pk0),
        (AlgId::MlKem1024, pk1),
        (AlgId::FrodoKem1344Shake, pk2),
        (AlgId::Hqc256, pk1),
    ];
    let four_out = combine_kem_v2(SuiteId::CtaiSovereignMaxHqc, 7, &four_s, &four_c, &four_p)?;
    assert_ne!(base.as_bytes(), four_out.as_bytes());

    // Sensitivity to flipping 1 bit in ANY ss_i.
    let mut ss0_flip = ss0;
    if let Some(b) = ss0_flip.first_mut() {
        *b ^= 0x01;
    }
    let out_ss0 = combine_kem_v2(
        SuiteId::CtaiSovereignMaxFrodo,
        7,
        &[
            (AlgId::X448, ss0_flip.as_slice()),
            (AlgId::MlKem1024, ss1.as_slice()),
            (AlgId::FrodoKem1344Shake, ss2.as_slice()),
        ],
        &cts,
        &pks,
    )?;
    assert_ne!(base.as_bytes(), out_ss0.as_bytes());

    let mut ss1_flip = ss1;
    if let Some(b) = ss1_flip.last_mut() {
        *b ^= 0x80;
    }
    let out_ss1 = combine_kem_v2(
        SuiteId::CtaiSovereignMaxFrodo,
        7,
        &[
            (AlgId::X448, ss0.as_slice()),
            (AlgId::MlKem1024, ss1_flip.as_slice()),
            (AlgId::FrodoKem1344Shake, ss2.as_slice()),
        ],
        &cts,
        &pks,
    )?;
    assert_ne!(base.as_bytes(), out_ss1.as_bytes());

    let mut ss2_flip = ss2;
    if let Some(b) = ss2_flip.get_mut(15) {
        *b ^= 0x10;
    }
    let out_ss2 = combine_kem_v2(
        SuiteId::CtaiSovereignMaxFrodo,
        7,
        &[
            (AlgId::X448, ss0.as_slice()),
            (AlgId::MlKem1024, ss1.as_slice()),
            (AlgId::FrodoKem1344Shake, ss2_flip.as_slice()),
        ],
        &cts,
        &pks,
    )?;
    assert_ne!(base.as_bytes(), out_ss2.as_bytes());

    // Sensitivity to flipping 1 bit in ANY ct_i.
    let mut ct0_flip = ct0;
    if let Some(b) = ct0_flip.first_mut() {
        *b ^= 0x01;
    }
    let out_ct0 = combine_kem_v2(
        SuiteId::CtaiSovereignMaxFrodo,
        7,
        &secrets,
        &[
            (AlgId::X448, ct0_flip.as_slice()),
            (AlgId::MlKem1024, ct1.as_slice()),
            (AlgId::FrodoKem1344Shake, ct2.as_slice()),
        ],
        &pks,
    )?;
    assert_ne!(base.as_bytes(), out_ct0.as_bytes());

    let mut ct1_flip = ct1;
    if let Some(b) = ct1_flip.last_mut() {
        *b ^= 0x02;
    }
    let out_ct1 = combine_kem_v2(
        SuiteId::CtaiSovereignMaxFrodo,
        7,
        &secrets,
        &[
            (AlgId::X448, ct0.as_slice()),
            (AlgId::MlKem1024, ct1_flip.as_slice()),
            (AlgId::FrodoKem1344Shake, ct2.as_slice()),
        ],
        &pks,
    )?;
    assert_ne!(base.as_bytes(), out_ct1.as_bytes());

    let mut ct2_flip = ct2;
    if let Some(b) = ct2_flip.get_mut(40) {
        *b ^= 0x04;
    }
    let out_ct2 = combine_kem_v2(
        SuiteId::CtaiSovereignMaxFrodo,
        7,
        &secrets,
        &[
            (AlgId::X448, ct0.as_slice()),
            (AlgId::MlKem1024, ct1.as_slice()),
            (AlgId::FrodoKem1344Shake, ct2_flip.as_slice()),
        ],
        &pks,
    )?;
    assert_ne!(base.as_bytes(), out_ct2.as_bytes());

    // Sensitivity to flipping 1 bit in ANY pk_dig_i.
    let mut pk0_flip = pk0;
    if let Some(b) = pk0_flip.first_mut() {
        *b ^= 0x01;
    }
    let out_pk0 = combine_kem_v2(
        SuiteId::CtaiSovereignMaxFrodo,
        7,
        &secrets,
        &cts,
        &[
            (AlgId::X448, pk0_flip),
            (AlgId::MlKem1024, pk1),
            (AlgId::FrodoKem1344Shake, pk2),
        ],
    )?;
    assert_ne!(base.as_bytes(), out_pk0.as_bytes());

    let mut pk1_flip = pk1;
    if let Some(b) = pk1_flip.get_mut(31) {
        *b ^= 0x08;
    }
    let out_pk1 = combine_kem_v2(
        SuiteId::CtaiSovereignMaxFrodo,
        7,
        &secrets,
        &cts,
        &[
            (AlgId::X448, pk0),
            (AlgId::MlKem1024, pk1_flip),
            (AlgId::FrodoKem1344Shake, pk2),
        ],
    )?;
    assert_ne!(base.as_bytes(), out_pk1.as_bytes());

    let mut pk2_flip = pk2;
    if let Some(b) = pk2_flip.last_mut() {
        *b ^= 0x80;
    }
    let out_pk2 = combine_kem_v2(
        SuiteId::CtaiSovereignMaxFrodo,
        7,
        &secrets,
        &cts,
        &[
            (AlgId::X448, pk0),
            (AlgId::MlKem1024, pk1),
            (AlgId::FrodoKem1344Shake, pk2_flip),
        ],
    )?;
    assert_ne!(base.as_bytes(), out_pk2.as_bytes());

    // Sensitivity to suite_id, epoch, and component ordering.
    let out_suite = combine_kem_v2(SuiteId::CtaiSovereignTurboMrae, 7, &secrets, &cts, &pks)?;
    assert_ne!(base.as_bytes(), out_suite.as_bytes());

    let out_epoch = combine_kem_v2(SuiteId::CtaiSovereignMaxFrodo, 8, &secrets, &cts, &pks)?;
    assert_ne!(base.as_bytes(), out_epoch.as_bytes());

    let reordered_s = [
        (AlgId::MlKem1024, ss1.as_slice()),
        (AlgId::X448, ss0.as_slice()),
        (AlgId::FrodoKem1344Shake, ss2.as_slice()),
    ];
    let reordered_c = [
        (AlgId::MlKem1024, ct1.as_slice()),
        (AlgId::X448, ct0.as_slice()),
        (AlgId::FrodoKem1344Shake, ct2.as_slice()),
    ];
    let reordered_p = [
        (AlgId::MlKem1024, pk1),
        (AlgId::X448, pk0),
        (AlgId::FrodoKem1344Shake, pk2),
    ];
    let out_order = combine_kem_v2(
        SuiteId::CtaiSovereignMaxFrodo,
        7,
        &reordered_s,
        &reordered_c,
        &reordered_p,
    )?;
    assert_ne!(base.as_bytes(), out_order.as_bytes());

    Ok(())
}

fn check_kem_v2_suite<S: HybridKemSuite>(seed_byte: u8) -> Result<(), CtaiError> {
    let seed = DecapsulationSeed::<S>::from_seed([seed_byte; 64], 5);
    let dk = ExpandedDecapsulationKey::<S>::from_seed(&seed)?;
    let ek = dk.encapsulation_key();

    let mut rng = deterministic_rng(seed_byte);
    let (ct_wire, ss_enc) = encapsulate_kem_v2(ek, &mut rng)?;
    let ss_dec = decapsulate_kem_v2_expanded(&dk, &ct_wire)?;
    assert_eq!(ss_enc.as_bytes(), ss_dec.as_bytes());

    // Cached Frodo matrix A produces identical output.
    let dk_cached = ExpandedDecapsulationKey::<S>::from_seed(&seed)?.with_cached_frodo_matrix_a();
    let ss_cached = decapsulate_kem_v2_expanded(&dk_cached, &ct_wire)?;
    assert_eq!(ss_enc.as_bytes(), ss_cached.as_bytes());

    // Locate each component's ciphertext slice inside ct_wire and verify 1-bit tamper
    // yields implicit rejection (Ok(different_pseudorandom_secret), never an error oracle).
    let mut offset = 2usize; // skip suite_id[2]
    let mut rejected_secrets: Vec<[u8; 64]> = Vec::new();
    for _ in S::KEM_ALGS {
        let len_slice = ct_wire
            .get(offset + 2..offset + 6)
            .ok_or(CtaiError::MalformedHeader)?;
        let len_arr: [u8; 4] = len_slice
            .try_into()
            .map_err(|_| CtaiError::MalformedHeader)?;
        let comp_len =
            usize::try_from(u32::from_be_bytes(len_arr)).map_err(|_| CtaiError::MalformedHeader)?;
        let ct_start = offset + 6;
        let mut tampered = ct_wire.clone();
        if let Some(b) = tampered.get_mut(ct_start) {
            *b ^= 0x01;
        }
        let ss_rej = decapsulate_kem_v2_expanded(&dk, &tampered)?;
        assert_ne!(ss_rej.as_bytes(), ss_enc.as_bytes());
        for prev in &rejected_secrets {
            assert_ne!(prev, ss_rej.as_bytes());
        }
        rejected_secrets.push(*ss_rej.as_bytes());
        offset = ct_start + comp_len;
    }
    assert_eq!(offset, ct_wire.len());

    // Truncated and trailing-byte ct_wire rejected with MalformedHeader.
    if let Some(trunc) = ct_wire.get(..ct_wire.len() - 1) {
        assert!(decapsulate_kem_v2_expanded(&dk, trunc).is_err());
    }
    let mut trailing = ct_wire.clone();
    trailing.push(0xAA);
    assert!(matches!(
        decapsulate_kem_v2_expanded(&dk, &trailing),
        Err(CtaiError::MalformedHeader)
    ));

    // Wrong suite header byte in ct_wire rejected with MalformedHeader.
    let mut wrong_suite = ct_wire.clone();
    if let Some(b) = wrong_suite.get_mut(1) {
        *b ^= 0xFF;
    }
    assert!(matches!(
        decapsulate_kem_v2_expanded(&dk, &wrong_suite),
        Err(CtaiError::MalformedHeader)
    ));

    Ok(())
}

#[test]
fn kem_v2_roundtrip_and_implicit_rejection_across_suites() -> Result<(), CtaiError> {
    check_kem_v2_suite::<CtaiSovereignMaxFrodo>(0x41)?;
    check_kem_v2_suite::<CtaiInteropXWing>(0x42)?;
    check_kem_v2_suite::<CtaiSovereignTurboMrae>(0x43)?;
    Ok(())
}

fn hex_encode_64(bytes: &[u8; 64]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(128);
    for &b in bytes {
        if let Some(&hi) = HEX.get(usize::from(b >> 4)) {
            s.push(char::from(hi));
        }
        if let Some(&lo) = HEX.get(usize::from(b & 0x0F)) {
            s.push(char::from(lo));
        }
    }
    s
}

#[test]
fn locked_golden_sha3_512_determinism_vector_default_and_portable_scalar() -> Result<(), CtaiError>
{
    let mut transcript = Vec::new();

    // 1. Sandwich BUFF deterministic signatures across 0x0102, 0x0201, 0x0112.
    {
        let mut rng = deterministic_rng(0xA1);
        let sk_0102 = PreparedSigningKey::<CtaiSovereignMaxFrodo>::from_seed(&SigningSeed::<
            CtaiSovereignMaxFrodo,
        >::from_seed(
            [0x11u8; 64], 1
        ))?;
        let sig_0102 = buff_sign_prepared(
            &sk_0102,
            SigDomain::RawDetached,
            b"kat\x00ctx",
            b"golden-buff-0102",
            &mut rng,
        )?;
        buff_verify(
            sk_0102.verifying_key(),
            SigDomain::RawDetached,
            b"kat\x00ctx",
            b"golden-buff-0102",
            &sig_0102,
        )?;
        transcript.extend_from_slice(&sha3_512(&sig_0102));

        let sk_0201 =
            PreparedSigningKey::<CtaiInteropXWing>::from_seed(
                &SigningSeed::<CtaiInteropXWing>::from_seed([0x22u8; 64], 2),
            )?;
        let sig_0201 = buff_sign_prepared(
            &sk_0201,
            SigDomain::SignedContainer,
            b"kat-0201",
            b"golden-buff-0201",
            &mut rng,
        )?;
        buff_verify(
            sk_0201.verifying_key(),
            SigDomain::SignedContainer,
            b"kat-0201",
            b"golden-buff-0201",
            &sig_0201,
        )?;
        transcript.extend_from_slice(&sha3_512(&sig_0201));

        let sk_0112 = PreparedSigningKey::<CtaiSovereignTurboMrae>::from_seed(&SigningSeed::<
            CtaiSovereignTurboMrae,
        >::from_seed(
            [0x33u8; 64], 3
        ))?;
        let sig_0112 = buff_sign_prepared(
            &sk_0112,
            SigDomain::EnvelopeAttached,
            b"kat-0112",
            b"golden-buff-0112",
            &mut rng,
        )?;
        buff_verify(
            sk_0112.verifying_key(),
            SigDomain::EnvelopeAttached,
            b"kat-0112",
            b"golden-buff-0112",
            &sig_0112,
        )?;
        transcript.extend_from_slice(&sha3_512(&sig_0112));
    }

    // 2. Direct combine_kem_v2 synthetic deterministic vector.
    {
        let ss_comb = combine_kem_v2(
            SuiteId::CtaiSovereignTurboMrae,
            42,
            &[
                (AlgId::X448, &[0xA1u8; 56]),
                (AlgId::MlKem1024, &[0xB2u8; 32]),
                (AlgId::FrodoKem1344Shake, &[0xC3u8; 32]),
            ],
            &[
                (AlgId::X448, &[0xD4u8; 56]),
                (AlgId::MlKem1024, &[0xE5u8; 64]),
                (AlgId::FrodoKem1344Shake, &[0xF6u8; 96]),
            ],
            &[
                (AlgId::X448, [0x1Au8; 64]),
                (AlgId::MlKem1024, [0x2Bu8; 64]),
                (AlgId::FrodoKem1344Shake, [0x3Cu8; 64]),
            ],
        )?;
        transcript.extend_from_slice(ss_comb.as_bytes());
    }

    // 3. End-to-end encapsulate_kem_v2 / decapsulate_kem_v2_expanded across 0x0102, 0x0201, 0x0112.
    {
        let mut rng = deterministic_rng(0xB2);

        let dk_0102 =
            ExpandedDecapsulationKey::<CtaiSovereignMaxFrodo>::from_seed(&DecapsulationSeed::<
                CtaiSovereignMaxFrodo,
            >::from_seed(
                [0x44u8; 64], 10
            ))?;
        let (ct_0102, ss_0102_e) = encapsulate_kem_v2(dk_0102.encapsulation_key(), &mut rng)?;
        let ss_0102_d = decapsulate_kem_v2_expanded(&dk_0102, &ct_0102)?;
        assert_eq!(ss_0102_e.as_bytes(), ss_0102_d.as_bytes());
        transcript.extend_from_slice(&sha3_512(&ct_0102));
        transcript.extend_from_slice(ss_0102_e.as_bytes());

        let dk_0201 =
            ExpandedDecapsulationKey::<CtaiInteropXWing>::from_seed(&DecapsulationSeed::<
                CtaiInteropXWing,
            >::from_seed(
                [0x55u8; 64], 11
            ))?;
        let (ct_0201, ss_0201_e) = encapsulate_kem_v2(dk_0201.encapsulation_key(), &mut rng)?;
        let ss_0201_d = decapsulate_kem_v2_expanded(&dk_0201, &ct_0201)?;
        assert_eq!(ss_0201_e.as_bytes(), ss_0201_d.as_bytes());
        transcript.extend_from_slice(&sha3_512(&ct_0201));
        transcript.extend_from_slice(ss_0201_e.as_bytes());

        let dk_0112 =
            ExpandedDecapsulationKey::<CtaiSovereignTurboMrae>::from_seed(&DecapsulationSeed::<
                CtaiSovereignTurboMrae,
            >::from_seed(
                [0x66u8; 64], 12
            ))?;
        let (ct_0112, ss_0112_e) = encapsulate_kem_v2(dk_0112.encapsulation_key(), &mut rng)?;
        let ss_0112_d = decapsulate_kem_v2_expanded(&dk_0112, &ct_0112)?;
        assert_eq!(ss_0112_e.as_bytes(), ss_0112_d.as_bytes());
        transcript.extend_from_slice(&sha3_512(&ct_0112));
        transcript.extend_from_slice(ss_0112_e.as_bytes());
    }

    const EXPECTED_GOLDEN_SHA3_512: &str = "59f11c6db0f7a9b35e9bbbf41d168ff6446037a84a1f9d04def3998da9c34bd8514ebb980116a08484b7caee2ad838e5c5d81629de52c62598a7283602f4ff08";
    let golden = sha3_512(&transcript);
    let golden_hex = hex_encode_64(&golden);
    assert_eq!(golden_hex, EXPECTED_GOLDEN_SHA3_512);
    Ok(())
}

#[test]
fn buff_tag_width_is_384_bits_and_prevents_raw_cross_protocol_confusion() -> Result<(), CtaiError> {
    assert_eq!(BUFF_TAG_BYTES, 48);

    for_each_buff_cross_protocol_check::<CtaiSovereignMaxFrodo>(0x71)?;
    for_each_buff_cross_protocol_check::<CtaiInteropXWing>(0x72)?;
    Ok(())
}

fn for_each_buff_cross_protocol_check<S: CompositeSigSuite>(
    seed_byte: u8,
) -> Result<(), CtaiError> {
    let epoch = 11u32;
    let seed = SigningSeed::<S>::from_seed([seed_byte; 64], epoch);
    let sk = PreparedSigningKey::<S>::from_seed(&seed)?;
    let vk = sk.verifying_key();
    let ctx = b"cross-proto-ctx";
    let msg = b"cross-proto-payload";
    let mut rng = deterministic_rng(seed_byte);

    // 1. Passing SigDomain::BuffSandwich directly as outer caller domain MUST fail closed.
    assert_eq!(
        buff_sign_prepared(&sk, SigDomain::BuffSandwich, ctx, msg, &mut rng),
        Err(CtaiError::PolicyViolation)
    );
    assert_eq!(
        buff_sign_prepared_fault_hardened(&sk, SigDomain::BuffSandwich, ctx, msg, &mut rng),
        Err(CtaiError::PolicyViolation)
    );

    // 2. A valid BUFF inner sig_bundle MUST NOT verify as a Raw signature over h_msg.
    let buff_wire = buff_sign_prepared(&sk, SigDomain::RawDetached, ctx, msg, &mut rng)?;
    let header_len = BUFF_SANDWICH_MAGIC.len() + 2 + 4 + 4;
    let sig_bundle_end = buff_wire
        .len()
        .checked_sub(BUFF_TAG_BYTES)
        .ok_or(CtaiError::MalformedHeader)?;
    let inner_bundle = buff_wire
        .get(header_len..sig_bundle_end)
        .ok_or(CtaiError::MalformedHeader)?;
    let (_, h_msg, _) = ref_buff_components(vk, SigDomain::RawDetached, ctx, msg, inner_bundle)?;
    assert_eq!(
        verify_message(vk, SigDomain::RawDetached, ctx, &h_msg, inner_bundle),
        Err(CtaiError::AuthenticationFailed)
    );
    assert_eq!(
        buff_verify(vk, SigDomain::BuffSandwich, ctx, msg, &buff_wire),
        Err(CtaiError::AuthenticationFailed)
    );

    // 3. A Raw signature over h_msg wrapped with a fresh valid buff_mac MUST NOT verify as BUFF.
    let raw_sig = sign_message_prepared(&sk, SigDomain::RawDetached, ctx, &h_msg, &mut rng)?;
    let (_, _, forged_mac) = ref_buff_components(vk, SigDomain::RawDetached, ctx, msg, &raw_sig)?;
    let mut wrapped = Vec::new();
    wrapped.extend_from_slice(BUFF_SANDWICH_MAGIC);
    wrapped.extend_from_slice(&S::ID.to_be_bytes());
    wrapped.extend_from_slice(&epoch.to_be_bytes());
    wrapped.extend_from_slice(&(raw_sig.len() as u32).to_be_bytes());
    wrapped.extend_from_slice(&raw_sig);
    wrapped.extend_from_slice(&forged_mac);
    assert_eq!(
        buff_verify(vk, SigDomain::RawDetached, ctx, msg, &wrapped),
        Err(CtaiError::AuthenticationFailed)
    );
    Ok(())
}

#[test]
fn combine_kem_v2_rejects_non_kem_and_duplicate_alg_ids() {
    let ss = [0x11u8; 32];
    let ct = [0x22u8; 64];
    let pk = [0x33u8; 64];

    // Non-KEM signature AlgIds MUST be rejected with MalformedHeader
    for non_kem in [
        AlgId::Ed25519,
        AlgId::MlDsa65,
        AlgId::MlDsa87,
        AlgId::SlhDsaShake256s,
        AlgId::SlhDsaShake256f,
    ] {
        assert!(matches!(
            combine_kem_v2(
                SuiteId::CtaiSovereignMaxFrodo,
                1,
                &[(non_kem, ss.as_slice())],
                &[(non_kem, ct.as_slice())],
                &[(non_kem, pk)],
            ),
            Err(CtaiError::MalformedHeader)
        ));
    }

    // Duplicate AlgIds across component_secrets MUST be rejected with MalformedHeader
    assert!(matches!(
        combine_kem_v2(
            SuiteId::CtaiSovereignMaxFrodo,
            1,
            &[
                (AlgId::MlKem1024, ss.as_slice()),
                (AlgId::MlKem1024, ss.as_slice()),
            ],
            &[
                (AlgId::MlKem1024, ct.as_slice()),
                (AlgId::MlKem1024, ct.as_slice()),
            ],
            &[(AlgId::MlKem1024, pk), (AlgId::MlKem1024, pk)],
        ),
        Err(CtaiError::MalformedHeader)
    ));

    // Non-adjacent duplicate AlgId MUST also be rejected
    assert!(matches!(
        combine_kem_v2(
            SuiteId::CtaiSovereignMaxFrodo,
            1,
            &[
                (AlgId::X448, ss.as_slice()),
                (AlgId::MlKem1024, ss.as_slice()),
                (AlgId::X448, ss.as_slice()),
            ],
            &[
                (AlgId::X448, ct.as_slice()),
                (AlgId::MlKem1024, ct.as_slice()),
                (AlgId::X448, ct.as_slice()),
            ],
            &[(AlgId::X448, pk), (AlgId::MlKem1024, pk), (AlgId::X448, pk)],
        ),
        Err(CtaiError::MalformedHeader)
    ));
}
