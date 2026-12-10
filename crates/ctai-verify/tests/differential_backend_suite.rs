//! Differential golden-digest cross-verification suite (`default` SIMD/AES-NI/multi-core vs
//! `portable-scalar` + RustCrypto `soft` pure-scalar builds).
//!
//! Uses exclusively deterministic seeds and deterministic entropy (zero `OsEntropy`) to produce
//! canonical `SHA3-512` golden digests across:
//! - Direct primitives: `TurboSHAKE256`, `KT256` / `HopMAC256`, `AEGIS-256` + `CTX-384`,
//!   `FrodoKEM-1344-SHAKE` (raw, expanded, serial, cached Matrix A, and FO implicit rejection),
//!   and `SLH-DSA-SHAKE-256{s,f}` fast signing/verification.
//! - All 8 frozen suites (`0x0101`, `0x0102`, `0x0103`, `0x0112`, `0x0113`, `0x0114`, `0x0201`,
//!   `0x0301`) across `0x01 SingleRecip` (unsigned + `StE` signed), `0x02 MultiRecip` anonymous
//!   (unsigned + `StE` signed where permitted), `0x03 Signed` (attached + detached), and
//!   `0x04 StreamChunk` (multi-chunk).
//! - `0x05 SessionChannel` (2-flight 1-RTT handshake, bidirectional frames, symmetric Key Phase
//!   rotation, authenticated async PQ PCS rekey, and post-rekey traffic).
//! - `0x07 MerkleBatchSigned` (odd-promoted non-power-of-two and power-of-two blinded batches,
//!   header verification, canonical proof serialization/deserialization, and item verification).

#![forbid(unsafe_code)]

use std::fmt::Write as _;

use ctai_aead::{
    Aegis256Ctx384Session, raw_aegis256_decrypt_in_place_256, raw_aegis256_encrypt_in_place,
};
use ctai_combiners::{
    ExpandedDecapsulationKey, PreparedSigningKey, keygen_from_seed, sig_keygen_from_seed,
};
use ctai_envelope::{
    EnvelopeSuite, MerkleInclusionProof, RecipientMode, SessionChannel, StreamOpener, StreamSealer,
    open_envelope, open_envelope_expanded, open_envelope_expanded_serial, open_multi_recipient,
    open_multi_recipient_expanded, seal_envelope, seal_envelope_prepared, seal_multi_recipient,
    seal_multi_recipient_prepared, sign_envelope_prepared, sign_merkle_batch_prepared,
    verify_merkle_batch_header, verify_merkle_item_proof, verify_signed_envelope,
};
use ctai_primitives::drbg::{CtaiDrbg, CtaiFastDrbg, EntropySource};
use ctai_primitives::hash::sha3_512;
use ctai_primitives::kem::frodokem::{
    FRODO1344_MU_BYTES, FRODO1344_SALT_BYTES, FRODO1344_SEED_BYTES, Frodo1344ExpandedKey,
    FrodoKem1344Shake,
};
use ctai_primitives::sig::slh_dsa::{
    SLHDSA256_SEED_BYTES, SlhDsaShake256fPreparedKey, SlhDsaShake256fSig,
    SlhDsaShake256sPreparedKey, SlhDsaShake256sSig,
};
use ctai_primitives::turbo_hash::{
    TURBOSHAKE_DEFAULT_DOMAIN, TurboShake256Hasher, TurboShake256KeyedState, hopmac256, kt256,
    turboshake256,
};
use ctai_primitives::{
    AlgId, Cnsa2Strict, CtaiError, CtaiInteropXWing, CtaiSovereignBalanced, CtaiSovereignMaxFrodo,
    CtaiSovereignMaxHqc, CtaiSovereignStreamAegis, CtaiSovereignTurboMrae,
    CtaiSovereignTurboSwMrae, DecapsulationSeed, MinimumPolicy, SigningSeed, SuiteId,
};

struct DetEntropy(u8);

impl EntropySource for DetEntropy {
    fn fill_entropy(&mut self, dest: &mut [u8]) -> Result<(), CtaiError> {
        for (idx, b) in dest.iter_mut().enumerate() {
            *b = self.0.wrapping_add(idx as u8).wrapping_mul(43);
        }
        self.0 = self.0.wrapping_add(19);
        Ok(())
    }
}

struct GoldenTranscript {
    buf: Vec<u8>,
}

impl GoldenTranscript {
    fn new(label: &[u8]) -> Self {
        let mut t = Self { buf: Vec::new() };
        t.record(label);
        t
    }

    fn record(&mut self, data: &[u8]) {
        self.buf
            .extend_from_slice(&(data.len() as u64).to_be_bytes());
        self.buf.extend_from_slice(data);
    }

    fn finish_hex(self) -> String {
        let digest = sha3_512(&self.buf);
        let mut out = String::with_capacity(128);
        for b in digest {
            let _ = write!(&mut out, "{b:02x}");
        }
        out
    }
}

// Golden SHA3-512 hex constants (verified identical under default SIMD/multi-core and portable-scalar + soft backends)
const GOLDEN_PRIMITIVES_TURBOSHAKE_KT256: &str = "9ebf511992cda497a2448e4c4d6c735dc53940f064a4bd17bb4196e11a40e713c0c9e4851ab424797e0b79b1f54ce6c140a8060eece365f0ef17e5cf33c8d485";
const GOLDEN_PRIMITIVES_AEGIS256: &str = "811698e50323e0bffe60d3871dd7727c97ee53abfaf61707d3c9c35b18dfe1a40deeb49fb51370c8364823a21f7d502cd6b5c65104854557af977614c42ff038";
const GOLDEN_PRIMITIVES_FRODO1344: &str = "d6eed2cbdbd41288595408de996b1ecc5cc8651bf73548911ae20c2775cfdba3f4d3a0f0cc706321db566ad419f61f4b30c5fa36fc7075ce3a8be3fe73a2c721";
const GOLDEN_PRIMITIVES_SLHDSA_FAST: &str = "5c92a9341348cf99baffa7d9a369f2ebc45e337fab16eaede688247a2dfd6f5841c2e4177ba1ce2da11cf6a67fa1c512971eea4813ddc0a34b0235b344043233";

const GOLDEN_SUITE_0101: &str = "795f34af943835caeac6ac5b3ce4ec5e5326197ba5d5ab14535eb710db406855bc9ea8446dd9376bbec7167afa1470f61e5a97edf8622f405a098368c68cacd4";
const GOLDEN_SUITE_0102: &str = "beb4ed431a8dd84e0f4f3f2e5ded4599bcc32b0a7a55122c0812a15c32f8f2454a2924bea7dae665fa757361dfff526502c73bdd64c9bfd92adef6a654a99630";
const GOLDEN_SUITE_0103: &str = "72fd8b049c7b0eaf3667b577ae82b93a821a5683d7a80aa654b42697c76b1f8202e9f7c0f40e31a6326c2b73d7db6c36d5499a6406beb631b9946901345a7f9b";
const GOLDEN_SUITE_0112: &str = "8137530d8a516192c829761e60b58e0e5126a378dd56266b3663abf63200052706306690e2603ee85f00275d311293b9defcb3ad51192861e1bc222c18099674";
const GOLDEN_SUITE_0113: &str = "41bd67123ee65beb87903864be06c76b8466238d7fba7502fcf1e79962a65e6906673eddab91c6f6705a916af3966a7b2b92f83ecfd6aef4f41fce3309f8136e";
const GOLDEN_SUITE_0114: &str = "359eaa2bdcaad3dc5e7fa9a71fd7b95fc6f0e0a120daa3b14e117640b248190b959324230209286f964f4ace56a7ebca266afff1e19dde9915d66d22addcf63f";
const GOLDEN_SUITE_0201: &str = "1d68e5d2571cd1bc4f382fb4a797cc6956438c20dc16a6a35c3cc20f3a8f40d091aa9625c75a84108a3d7b774d8f340bf0a4cd0772c61701bee729635472c5d2";
const GOLDEN_SUITE_0301: &str = "b9b9d3f5e41415dca0234f88912cdbcac2caf9602b95adf7c248ef759af9cda4f48fde9954559e0e8535678f545254b060682610232237bf8a9fd40f8840bc63";

const GOLDEN_SESSION_0102: &str = "fffb1925433509628a2f8256c92562bad0da3fa329075707884a17a1cc2367001e3a18a0570248b4a11df4871566dd63170c7815a45c09fe75ca128c4591f9a2";
const GOLDEN_SESSION_0103: &str = "cb9e09ff93e5177425098dee57b296d7c48037bc01e04515aed0dbf7fd0e059af7542575cd100a8f4837dfad30c4178b80df064cc16e0b0ca31d868ebbe450e3";
const GOLDEN_SESSION_0112: &str = "dd1412333c76c608f500b55b2d277620f12325c892f19ff72f168422c34422464eb788b94aa484ce3a4bd1f52dc12f1449266cb1d47ca10073ecdfecda74226f";
const GOLDEN_SESSION_0113: &str = "100c0d341d6121184eaf4f91269f30236475bb0efcc0e40627583f182eaeaba9828bd7e3d0d03f3b62876e348149d28299e5dd87226068307f37d575934e70e3";
const GOLDEN_SESSION_0114: &str = "e60f386f7c95fc95d708962e8f8083fd50911af3238f5e0589107e9f66ab8ab8dcbde272f2a9e008af43425441f60c2882e14dc86196331acf0e21abad9b4146";
const GOLDEN_SESSION_0201: &str = "d6f182cf6c0dc913ec1b96b071bd90f2ad5f8ddf8874105be9d802fcc2b3e9250a79b557f9e2fe8ba44a949ecf939343af863d1abc426118703b62fa7fd6387d";
const GOLDEN_SESSION_0301: &str = "f0aef98920499667ec0c7a255c0fd32c1b079e2d0c233650f15987efca692d401e32950a319aebbbd7804ab5ca9e0b231ab800aaa394f2892cd65debe48c7c81";

const GOLDEN_MERKLE_0102: &str = "9a77f9f3f5f5869dc371075dd895fcbfa3e9b1a65c1f987562b19d78d7c3eee36a81b92835ef38be9c4264538e380c25a021c3a0ad6a245b9d093d226bd93149";
const GOLDEN_MERKLE_0201: &str = "18f1afea7b48f8efb851ed5c1a1ff63abe38f9eb519da868b8fd306e2fdc11c622a81945fa0514028deafdb86b35e8c71506ecb1925b588ed842940e814910b0";

fn check_golden(mismatches: &mut Vec<String>, label: &str, actual: &str, expected: &str) {
    if actual != expected {
        mismatches.push(format!("{label}: expected={expected} actual={actual}"));
    }
}

fn assert_no_mismatches(mismatches: &[String]) {
    assert!(
        mismatches.is_empty(),
        "differential golden digest mismatch(es):\n{}",
        mismatches.join("\n")
    );
}

#[test]
fn differential_primitives_turboshake_kt256_aegis_frodo_slhdsa() -> Result<(), CtaiError> {
    let mut mismatches = Vec::new();
    // 1. TurboSHAKE256, KT256 (single-node, multi-chunk, and parallel multi-chunk), and HopMAC256
    let mut tr_hash = GoldenTranscript::new(b"diff-turboshake-kt256-v1");
    let key = [0x5Cu8; 32];
    let keyed = TurboShake256KeyedState::new(&key, b"ctqc-diff-keyed-v1")?;

    for len in [0usize, 1, 135, 136, 137, 512, 1024] {
        let msg: Vec<u8> = (0..len)
            .map(|i| (i as u8).wrapping_mul(37).wrapping_add(11))
            .collect();
        let mut one_shot = [0u8; 64];
        turboshake256(&msg, TURBOSHAKE_DEFAULT_DOMAIN, &mut one_shot)?;

        let mut inc = TurboShake256Hasher::new();
        let split = len / 3;
        if let Some((a, b)) = msg.split_at_checked(split) {
            inc.update(a);
            inc.update(b);
        }
        let mut streamed = [0u8; 64];
        inc.finalize_xof(TURBOSHAKE_DEFAULT_DOMAIN, &mut streamed)?;
        assert_eq!(one_shot, streamed);

        let mut kh = keyed.hasher();
        kh.update(&msg);
        let mut keyed_out = [0u8; 48];
        kh.finalize_xof(TURBOSHAKE_DEFAULT_DOMAIN, &mut keyed_out)?;

        tr_hash.record(&one_shot);
        tr_hash.record(&keyed_out);
    }

    for len in [0usize, 64, 8192, 8193, 24_576, 65_537] {
        let msg: Vec<u8> = (0..len)
            .map(|i| ((i.wrapping_mul(73) ^ (i >> 3)) & 0xFF) as u8)
            .collect();
        let mut kt_out = [0u8; 64];
        kt256(&msg, b"ctqc-diff-kt256", &mut kt_out)?;
        let mut hop_out = [0u8; 48];
        hopmac256(&key, &msg, b"ctqc-diff-hopmac256", &mut hop_out)?;
        tr_hash.record(&kt_out);
        tr_hash.record(&hop_out);
    }
    check_golden(
        &mut mismatches,
        "primitives_turboshake_kt256",
        &tr_hash.finish_hex(),
        GOLDEN_PRIMITIVES_TURBOSHAKE_KT256,
    );

    // 2. RFC 10032 AEGIS-256 (raw + CTX-384 committing session across block-aligned & tail lengths)
    let mut tr_aegis = GoldenTranscript::new(b"diff-aegis256-v1");
    let aegis_key = [0x9Au8; 32];
    let aegis_nonce = [0x3Eu8; 32];
    let aegis_sess = Aegis256Ctx384Session::new(SuiteId::CtaiSovereignStreamAegis, &aegis_key)?;

    for len in [0usize, 1, 15, 16, 17, 64, 1024, 4111] {
        let pt: Vec<u8> = (0..len)
            .map(|i| (i as u8).wrapping_mul(29).wrapping_add(7))
            .collect();
        let ad_a = b"ctqc-diff-aegis-ad-part1";
        let ad_b = b"ctqc-diff-aegis-ad-part2-extra-bytes";

        // Raw AEGIS-256 roundtrip
        let mut raw_buf = pt.clone();
        let (t128, t256) =
            raw_aegis256_encrypt_in_place(&aegis_key, &aegis_nonce, ad_a, &mut raw_buf)?;
        tr_aegis.record(&raw_buf);
        tr_aegis.record(&t128);
        tr_aegis.record(&t256);
        raw_aegis256_decrypt_in_place_256(&aegis_key, &aegis_nonce, ad_a, &mut raw_buf, &t256)?;
        assert_eq!(raw_buf, pt);

        // CTX-384 committing session roundtrip
        let mut ctx_buf = pt.clone();
        let ctx_tag = aegis_sess.seal_in_place_parts(&aegis_nonce, &[ad_a, ad_b], &mut ctx_buf)?;
        tr_aegis.record(&ctx_buf);
        tr_aegis.record(&ctx_tag);
        aegis_sess.open_in_place_parts(&aegis_nonce, &[ad_a, ad_b], &mut ctx_buf, &ctx_tag)?;
        assert_eq!(ctx_buf, pt);
    }
    check_golden(
        &mut mismatches,
        "primitives_aegis256",
        &tr_aegis.finish_hex(),
        GOLDEN_PRIMITIVES_AEGIS256,
    );

    // 3. FrodoKEM-1344-SHAKE (raw, expanded, serial, cached Matrix A, and FO implicit rejection)
    let mut tr_frodo = GoldenTranscript::new(b"diff-frodokem1344-v1");
    let mut frodo_seed = [0u8; FRODO1344_SEED_BYTES];
    for (i, b) in frodo_seed.iter_mut().enumerate() {
        *b = (i as u8).wrapping_mul(17).wrapping_add(5);
    }
    let mu = [0x61u8; FRODO1344_MU_BYTES];
    let salt = [0xC3u8; FRODO1344_SALT_BYTES];

    let pk = FrodoKem1344Shake::public_key_from_seed(&frodo_seed);
    let exp = Frodo1344ExpandedKey::from_seed(&frodo_seed);
    let exp_cached = Frodo1344ExpandedKey::from_seed(&frodo_seed).with_cached_matrix_a();
    assert_eq!(pk.as_slice(), exp.public_key_bytes());
    assert_eq!(pk.as_slice(), exp_cached.public_key_bytes());

    let (ct, ss_enc) = FrodoKem1344Shake::encapsulate_deterministic(&pk, &mu, &salt)?;
    let ss_raw = FrodoKem1344Shake::decapsulate_from_seed(&frodo_seed, &ct)?;
    let ss_exp = exp.decapsulate(&ct)?;
    let ss_ser = exp.decapsulate_serial(&ct)?;
    let ss_cached = exp_cached.decapsulate(&ct)?;
    let ss_cached_ser = exp_cached.decapsulate_serial(&ct)?;
    assert_eq!(ss_enc, ss_raw);
    assert_eq!(ss_enc, ss_exp);
    assert_eq!(ss_enc, ss_ser);
    assert_eq!(ss_enc, ss_cached);
    assert_eq!(ss_enc, ss_cached_ser);

    // Constant-time FO implicit rejection on tampered ciphertext MUST match across all paths
    let mut bad_ct = ct.clone();
    if let Some(b) = bad_ct.get_mut(1344) {
        *b ^= 0x01;
    }
    let rej_exp = exp.decapsulate(&bad_ct)?;
    let rej_ser = exp.decapsulate_serial(&bad_ct)?;
    let rej_cached = exp_cached.decapsulate(&bad_ct)?;
    assert_ne!(rej_exp, ss_enc);
    assert_eq!(rej_exp, rej_ser);
    assert_eq!(rej_exp, rej_cached);

    tr_frodo.record(&pk);
    tr_frodo.record(&ct);
    tr_frodo.record(&ss_enc);
    tr_frodo.record(&rej_exp);
    check_golden(
        &mut mismatches,
        "primitives_frodo1344",
        &tr_frodo.finish_hex(),
        GOLDEN_PRIMITIVES_FRODO1344,
    );

    // 4. SLH-DSA-fast (256s and 256f deterministic signing & verification)
    let mut tr_slh = GoldenTranscript::new(b"diff-slh-dsa-fast-v1");
    let mut slh_seed_s = [0u8; SLHDSA256_SEED_BYTES];
    let mut slh_seed_f = [0u8; SLHDSA256_SEED_BYTES];
    for (i, b) in slh_seed_s.iter_mut().enumerate() {
        *b = (i as u8).wrapping_mul(13).wrapping_add(3);
    }
    for (i, b) in slh_seed_f.iter_mut().enumerate() {
        *b = (i as u8).wrapping_mul(23).wrapping_add(9);
    }
    let opt_rand = [0x42u8; 32];
    let slh_msg = b"ctqc-differential-slh-dsa-message";
    let slh_ctx = b"ctqc-diff-ctx";

    let prep_s = SlhDsaShake256sPreparedKey::from_seed(&slh_seed_s);
    let vk_s = SlhDsaShake256sSig::verifying_key_from_seed(&slh_seed_s);
    assert_eq!(&vk_s, prep_s.verifying_key_bytes());
    let sig_s = prep_s.sign_deterministic(slh_msg, slh_ctx, Some(&opt_rand))?;
    SlhDsaShake256sSig::verify(&vk_s, slh_msg, slh_ctx, &sig_s)?;

    let prep_f = SlhDsaShake256fPreparedKey::from_seed(&slh_seed_f);
    let vk_f = SlhDsaShake256fSig::verifying_key_from_seed(&slh_seed_f);
    assert_eq!(&vk_f, prep_f.verifying_key_bytes());
    let sig_f = prep_f.sign_deterministic(slh_msg, slh_ctx, Some(&opt_rand))?;
    SlhDsaShake256fSig::verify(&vk_f, slh_msg, slh_ctx, &sig_f)?;

    tr_slh.record(&vk_s);
    tr_slh.record(&sig_s);
    tr_slh.record(&vk_f);
    tr_slh.record(&sig_f);
    check_golden(
        &mut mismatches,
        "primitives_slhdsa_fast",
        &tr_slh.finish_hex(),
        GOLDEN_PRIMITIVES_SLHDSA_FAST,
    );

    assert_no_mismatches(&mismatches);
    Ok(())
}

fn verify_suite_golden<S: EnvelopeSuite>(
    policy: MinimumPolicy,
    seed_tag: u8,
    expected_hex: &str,
    mismatches: &mut Vec<String>,
) -> Result<(), CtaiError> {
    let mut rng = CtaiDrbg::new_from_entropy(DetEntropy(seed_tag))?;
    let mut fast_rng = CtaiFastDrbg::new_from_entropy(DetEntropy(seed_tag.wrapping_add(5)))?;

    let sk = DecapsulationSeed::<S>::from_seed([seed_tag; 64], 2);
    let dk = ExpandedDecapsulationKey::from_seed(&sk)?;
    let ek = keygen_from_seed(&sk)?;
    assert_eq!(ek.as_wire_bytes(), dk.encapsulation_key().as_wire_bytes());

    let dk_cached = if S::KEM_ALGS.contains(&AlgId::FrodoKem1344Shake) {
        Some(ExpandedDecapsulationKey::from_seed(&sk)?.with_cached_frodo_matrix_a())
    } else {
        None
    };

    let sig_sk = SigningSeed::<S>::from_seed([seed_tag.wrapping_add(1); 64], 2);
    let sig_prep = PreparedSigningKey::from_seed(&sig_sk)?;
    let sig_vk = sig_keygen_from_seed(&sig_sk)?;

    let payload: Vec<u8> = (0..512usize)
        .map(|i| (i as u8).wrapping_mul(31).wrapping_add(seed_tag))
        .collect();
    let aad = b"ctqc-diff-envelope-aad-v1";

    let mut tr = GoldenTranscript::new(S::NAME.as_bytes());
    tr.record(ek.as_wire_bytes());
    tr.record(sig_vk.as_wire_bytes());

    // 1. 0x01 SingleRecip unsigned
    let env_unsigned = seal_envelope(&mut rng, &ek, None, &payload, aad, &policy)?;
    assert_eq!(
        open_envelope(&sk, None, &env_unsigned, aad, &policy)?.as_slice(),
        payload.as_slice()
    );
    assert_eq!(
        open_envelope_expanded(&dk, None, &env_unsigned, aad, &policy)?.as_slice(),
        payload.as_slice()
    );
    assert_eq!(
        open_envelope_expanded_serial(&dk, None, &env_unsigned, aad, &policy)?.as_slice(),
        payload.as_slice()
    );
    if let Some(ref dk_c) = dk_cached {
        assert_eq!(
            open_envelope_expanded(dk_c, None, &env_unsigned, aad, &policy)?.as_slice(),
            payload.as_slice()
        );
    }
    tr.record(&env_unsigned);

    // 2. 0x01 SingleRecip signed (StE)
    let env_signed =
        seal_envelope_prepared(&mut fast_rng, &ek, Some(&sig_prep), &payload, aad, &policy)?;
    assert_eq!(
        open_envelope_expanded(&dk, Some(&sig_vk), &env_signed, aad, &policy)?.as_slice(),
        payload.as_slice()
    );
    if let Some(ref dk_c) = dk_cached {
        assert_eq!(
            open_envelope_expanded(dk_c, Some(&sig_vk), &env_signed, aad, &policy)?.as_slice(),
            payload.as_slice()
        );
    }
    tr.record(&env_signed);

    // 3. 0x02 MultiRecip anonymous (unsigned + StE signed where allowed)
    if S::ALLOWS_MULTI_RECIPIENT {
        let sk2 = DecapsulationSeed::<S>::from_seed([seed_tag.wrapping_add(2); 64], 2);
        let dk2 = ExpandedDecapsulationKey::from_seed(&sk2)?;
        let ek2 = dk2.encapsulation_key();

        let m_anon = seal_multi_recipient(
            &mut rng,
            &[&ek, ek2],
            RecipientMode::Anonymous,
            None,
            &payload,
            aad,
            &policy,
        )?;
        assert_eq!(
            open_multi_recipient(&sk, None, &m_anon, aad, &policy)?.as_slice(),
            payload.as_slice()
        );
        assert_eq!(
            open_multi_recipient_expanded(&dk2, None, &m_anon, aad, &policy)?.as_slice(),
            payload.as_slice()
        );
        tr.record(&m_anon);

        let m_anon_ste = seal_multi_recipient_prepared(
            &mut fast_rng,
            &[&ek, ek2],
            RecipientMode::Anonymous,
            Some(&sig_prep),
            &payload,
            aad,
            &policy,
        )?;
        assert_eq!(
            open_multi_recipient_expanded(&dk, Some(&sig_vk), &m_anon_ste, aad, &policy)?
                .as_slice(),
            payload.as_slice()
        );
        assert_eq!(
            open_multi_recipient_expanded(&dk2, Some(&sig_vk), &m_anon_ste, aad, &policy)?
                .as_slice(),
            payload.as_slice()
        );
        tr.record(&m_anon_ste);
    }

    // 4. 0x03 Signed (attached + detached)
    let sig_att = sign_envelope_prepared(&mut fast_rng, &sig_prep, &payload, aad, false, &policy)?;
    assert_eq!(
        verify_signed_envelope(&sig_vk, &sig_att, None, aad, &policy)?.as_slice(),
        payload.as_slice()
    );
    tr.record(&sig_att);

    let sig_det = sign_envelope_prepared(&mut fast_rng, &sig_prep, &payload, aad, true, &policy)?;
    assert!(verify_signed_envelope(&sig_vk, &sig_det, Some(&payload), aad, &policy)?.is_empty());
    tr.record(&sig_det);

    // 5. 0x04 StreamChunk (3 sequential chunks)
    let mut sealer = StreamSealer::new(&mut fast_rng, &ek, aad, &policy)?;
    let c0 = sealer.seal_chunk(&mut fast_rng, &payload, false)?;
    let c1 = sealer.seal_chunk(&mut fast_rng, b"ctqc-stream-middle-chunk", false)?;
    let c2 = sealer.seal_chunk(&mut fast_rng, b"ctqc-stream-final-chunk!", true)?;
    let mut opener = StreamOpener::new_expanded(&dk, aad.to_vec(), policy)?;
    assert_eq!(opener.open_chunk(&c0)?.as_slice(), payload.as_slice());
    assert_eq!(
        opener.open_chunk(&c1)?.as_slice(),
        b"ctqc-stream-middle-chunk".as_slice()
    );
    assert_eq!(
        opener.open_chunk(&c2)?.as_slice(),
        b"ctqc-stream-final-chunk!".as_slice()
    );
    opener.finish()?;
    tr.record(&c0);
    tr.record(&c1);
    tr.record(&c2);

    check_golden(mismatches, S::NAME, &tr.finish_hex(), expected_hex);
    Ok(())
}

#[test]
fn differential_all_eight_suites_envelopes() -> Result<(), CtaiError> {
    let exp = ctai_primitives::ExperimentalSuiteAccess::acknowledge_non_v1_profile();
    let sov_non_lat = MinimumPolicy::sovereign_max_non_lattice(1, &exp);
    let sov = MinimumPolicy::sovereign_max(1, &exp);
    let hft = MinimumPolicy::sovereign_stream_hft(1, &exp);
    let bal = MinimumPolicy::sovereign_max(1, &exp)
        .with_min_pq_sig_families(1)
        .with_require_mrae(false);
    let interop = MinimumPolicy::interop_xwing(1, &exp);
    let cnsa = MinimumPolicy::cnsa2_strict_opt_in(1, &exp);

    let mut mismatches = Vec::new();
    verify_suite_golden::<CtaiSovereignMaxHqc>(
        sov_non_lat,
        11,
        GOLDEN_SUITE_0101,
        &mut mismatches,
    )?;
    verify_suite_golden::<CtaiSovereignMaxFrodo>(sov, 12, GOLDEN_SUITE_0102, &mut mismatches)?;
    verify_suite_golden::<CtaiSovereignBalanced>(bal, 13, GOLDEN_SUITE_0103, &mut mismatches)?;
    verify_suite_golden::<CtaiSovereignTurboMrae>(sov, 14, GOLDEN_SUITE_0112, &mut mismatches)?;
    verify_suite_golden::<CtaiSovereignTurboSwMrae>(sov, 15, GOLDEN_SUITE_0113, &mut mismatches)?;
    verify_suite_golden::<CtaiSovereignStreamAegis>(hft, 16, GOLDEN_SUITE_0114, &mut mismatches)?;
    verify_suite_golden::<CtaiInteropXWing>(interop, 17, GOLDEN_SUITE_0201, &mut mismatches)?;
    verify_suite_golden::<Cnsa2Strict>(cnsa, 18, GOLDEN_SUITE_0301, &mut mismatches)?;
    assert_no_mismatches(&mismatches);
    Ok(())
}

fn verify_session_golden<S: EnvelopeSuite>(
    policy: MinimumPolicy,
    seed_tag: u8,
    expected_hex: &str,
    mismatches: &mut Vec<String>,
) -> Result<(), CtaiError> {
    let mut rng = CtaiFastDrbg::new_from_entropy(DetEntropy(seed_tag))?;
    let sk = DecapsulationSeed::<S>::from_seed([seed_tag; 64], 2);
    let dk = ExpandedDecapsulationKey::from_seed(&sk)?;
    let ek = dk.encapsulation_key();
    let aad = b"ctqc-diff-session-aad-v1";

    let mut tr = GoldenTranscript::new(S::NAME.as_bytes());

    let (pending, client_hello) = SessionChannel::<S>::initiate(&mut rng, ek, aad, &policy)?;
    let (server_raw, server_finish) =
        SessionChannel::<S>::accept_expanded(&mut rng, &dk, &client_hello, aad, &policy)?;
    let client_raw = pending.finish(&server_finish)?;

    let mut client = client_raw.with_key_phase_limit(64)?;
    let mut server = server_raw.with_key_phase_limit(64)?;

    tr.record(&client_hello);
    tr.record(&server_finish);

    // Send 66 client->server frames to cross symmetric Key Phase boundary (generation 0 -> 1)
    for i in 0u8..66u8 {
        let msg = [i.wrapping_mul(7).wrapping_add(seed_tag); 48];
        let frame = client.seal_frame(&msg)?;
        let opened = server.open_frame(&frame)?;
        assert_eq!(opened.as_slice(), msg.as_slice());
        tr.record(&frame);
    }
    assert_eq!(client.tx_phase_generation(), 1);
    assert_eq!(server.rx_phase_generation(), 1);

    // Server->client frames
    for i in 0u8..4u8 {
        let msg = [i.wrapping_mul(13).wrapping_add(3); 96];
        let frame = server.seal_frame(&msg)?;
        let opened = client.open_frame(&frame)?;
        assert_eq!(opened.as_slice(), msg.as_slice());
        tr.record(&frame);
    }

    // Authenticated async PQ PCS rekey
    let (pending_rk, rekey_wire) = client.initiate_pq_rekey(&mut rng, ek, &policy)?;
    tr.record(&rekey_wire);
    server.apply_pq_rekey_expanded(&dk, &rekey_wire, &policy)?;
    client.activate_pq_rekey(pending_rk)?;
    assert_eq!(client.pq_rekey_epoch(), 1);
    assert_eq!(server.pq_rekey_epoch(), 1);

    // Post-rekey bidirectional frames
    let c_post = client.seal_frame(b"post-rekey-client-to-server-payload")?;
    assert_eq!(
        server.open_frame(&c_post)?.as_slice(),
        b"post-rekey-client-to-server-payload".as_slice()
    );
    tr.record(&c_post);

    let s_post = server.seal_frame(b"post-rekey-server-to-client-payload")?;
    assert_eq!(
        client.open_frame(&s_post)?.as_slice(),
        b"post-rekey-server-to-client-payload".as_slice()
    );
    tr.record(&s_post);

    check_golden(mismatches, S::NAME, &tr.finish_hex(), expected_hex);
    Ok(())
}

#[test]
fn differential_session_channel_handshake_frames_and_rekey() -> Result<(), CtaiError> {
    let exp = ctai_primitives::ExperimentalSuiteAccess::acknowledge_non_v1_profile();
    let sov = MinimumPolicy::sovereign_max(1, &exp);
    let hft = MinimumPolicy::sovereign_stream_hft(1, &exp);
    let bal = MinimumPolicy::sovereign_max(1, &exp)
        .with_min_pq_sig_families(1)
        .with_require_mrae(false);
    let interop = MinimumPolicy::interop_xwing(1, &exp);
    let cnsa = MinimumPolicy::cnsa2_strict_opt_in(1, &exp);

    let mut mismatches = Vec::new();
    verify_session_golden::<CtaiSovereignMaxFrodo>(sov, 41, GOLDEN_SESSION_0102, &mut mismatches)?;
    verify_session_golden::<CtaiSovereignBalanced>(bal, 42, GOLDEN_SESSION_0103, &mut mismatches)?;
    verify_session_golden::<CtaiSovereignTurboMrae>(sov, 43, GOLDEN_SESSION_0112, &mut mismatches)?;
    verify_session_golden::<CtaiSovereignTurboSwMrae>(
        sov,
        44,
        GOLDEN_SESSION_0113,
        &mut mismatches,
    )?;
    verify_session_golden::<CtaiSovereignStreamAegis>(
        hft,
        45,
        GOLDEN_SESSION_0114,
        &mut mismatches,
    )?;
    verify_session_golden::<CtaiInteropXWing>(interop, 46, GOLDEN_SESSION_0201, &mut mismatches)?;
    verify_session_golden::<Cnsa2Strict>(cnsa, 47, GOLDEN_SESSION_0301, &mut mismatches)?;
    assert_no_mismatches(&mismatches);
    Ok(())
}

fn verify_merkle_golden<S: EnvelopeSuite>(
    policy: MinimumPolicy,
    seed_tag: u8,
    expected_hex: &str,
    mismatches: &mut Vec<String>,
) -> Result<(), CtaiError> {
    let mut rng = CtaiFastDrbg::new_from_entropy(DetEntropy(seed_tag))?;
    let sk = SigningSeed::<S>::from_seed([seed_tag; 64], 2);
    let prep = PreparedSigningKey::from_seed(&sk)?;
    let vk = sig_keygen_from_seed(&sk)?;
    let aad = b"ctqc-diff-merkle-aad-v1";

    let mut tr = GoldenTranscript::new(S::NAME.as_bytes());

    // Cover both non-power-of-two (19 leaves: odd-node promotion) and power-of-two (64 leaves)
    for count in [19usize, 64usize] {
        let owned: Vec<[u8; 64]> = (0..count)
            .map(|i| [(i as u8).wrapping_mul(11).wrapping_add(seed_tag); 64])
            .collect();
        let refs: Vec<&[u8]> = owned.iter().map(|a| a.as_slice()).collect();

        let batch = sign_merkle_batch_prepared(&mut rng, &prep, &refs, aad, &policy)?;
        let vroot = verify_merkle_batch_header(&vk, batch.header_wire(), aad, &policy)?;
        assert_eq!(vroot.root(), batch.root());
        assert_eq!(vroot.leaf_count(), batch.leaf_count());

        tr.record(batch.header_wire());
        tr.record(batch.root());

        for (idx, msg) in refs.iter().enumerate() {
            let proof = batch.extract_proof(idx)?;
            let wire = proof.to_bytes()?;
            let parsed = MerkleInclusionProof::from_bytes(&wire)?;
            assert_eq!(parsed, proof);
            verify_merkle_item_proof(&vroot, msg, &parsed)?;
            tr.record(&wire);
        }
    }

    check_golden(mismatches, S::NAME, &tr.finish_hex(), expected_hex);
    Ok(())
}

#[test]
fn differential_merkle_batch_signed() -> Result<(), CtaiError> {
    let exp = ctai_primitives::ExperimentalSuiteAccess::acknowledge_non_v1_profile();
    let sov = MinimumPolicy::sovereign_max(1, &exp);
    let interop = MinimumPolicy::interop_xwing(1, &exp);

    let mut mismatches = Vec::new();
    verify_merkle_golden::<CtaiSovereignMaxFrodo>(sov, 61, GOLDEN_MERKLE_0102, &mut mismatches)?;
    verify_merkle_golden::<CtaiInteropXWing>(interop, 62, GOLDEN_MERKLE_0201, &mut mismatches)?;
    assert_no_mismatches(&mismatches);
    Ok(())
}
