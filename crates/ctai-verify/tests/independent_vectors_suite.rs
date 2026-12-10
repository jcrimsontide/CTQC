//! Authoritative Independent Test Vectors & Spec-Edge Verification Suite for CTQC.
//!
//! Offline, deterministic, zero-network, `#![forbid(unsafe_code)]`, zero-panic verification
//! covering 6 independent cryptographic specification and cross-lineage oracle categories:
//!
//! 1. **NIST FIPS 203 (`ML-KEM-768` & `ML-KEM-1024`)** — `C2SP/CCTV modulus/` non-reduced
//!    12-bit coefficient traps (`3329..=4095` across first, middle, and final positions,
//!    both direct and through composite `parse_encapsulation_key` + `encapsulate`), exact
//!    FIPS 203 §6.3 `J(z || c) = SHAKE256(z || c, 32)` FO implicit rejection, and live
//!    OpenSSL 3.5.10 + Botan 3.12.0 cross-verified deterministic KeyGen/Encap/Decap vectors.
//! 2. **NIST FIPS 204 (`ML-DSA-65` & `ML-DSA-87`)** — `C2SP/CCTV strcmp/` embedded `0x00`
//!    NUL-byte traps in both `message` and `ctx`, exact `255`-byte accept / `256`-byte reject
//!    FIPS 204 context boundaries, signature truncation / trailing-byte / hint / norm traps,
//!    and deterministic (`rand = [0; 32]`) vectors cross-checked against OpenSSL 3.5.10
//!    (empty, NUL-embedded, and `255`-byte `ctx`), pinned via `SHA3-512` golden digests of the
//!    full key/signature wire outputs (Botan 3.12.0 cross-checks randomized empty-context
//!    ML-DSA interoperability separately).
//! 3. **NIST FIPS 205 (`SLH-DSA-SHAKE-256f` & `SLH-DSA-SHAKE-256s`)** — CTQC owned fast
//!    engine cross-verified byte-for-byte against OpenSSL 3.5.10 and the `slh-dsa 0.2.0` crate
//!    across deterministic (`opt_rand = None`) empty `ctx`, NUL-embedded `ctx` (`b"a\x00b"` vs
//!    `b"a\x00c"`), and `255`-byte max `ctx` (pinned via `SHA3-512` golden digests of the full
//!    signatures), plus `256`-byte rejection and signature corruption traps (Botan 3.12.0
//!    cross-checks randomized empty-context SLH-DSA interoperability separately).
//! 4. **RFC 7748 / RFC 8032 / Wycheproof Classical Curve Traps (`X25519`, `X448`, `Ed25519`)** —
//!    All canonical & bit-255-set X25519 low-order points (constant-time KMAC256 implicit
//!    rejection vs X-Wing raw DH zero), RFC 7748 §5 bit-255 masking, all X448 low-order
//!    points + non-canonical `0xFF^56` reduction, and Ed25519 `S + L` / `S >= L` scalar
//!    malleability, all 8 Edwards25519 torsion points (as both `R` and `vk`), non-canonical
//!    public keys, and NUL-byte message traps.
//! 5. **ISO/IEC 18033-2:2006/Amd 2:2026 `FrodoKEM-1344-SHAKE`, IETF `X-Wing` Draft-11, and
//!    Composite Combiner Cross-Spec Traps (`CTAI-SIG-COMB-v1` `0x0102` & `RFC 10073` `0x0201`)** —
//!    Official PQCrypto-LWEKE COUNT=0 KAT + live Botan 3.12.0 FrodoKEM-1344-SHAKE vector,
//!    multi-offset FrodoKEM ciphertext tamper exact `SHAKE256(ct || s, 32)` implicit rejection,
//!    X-Wing Appendix C Vector 1, and NUL-truncated context/message & cross-domain signature replay traps.
//! 6. **Symmetric AEAD Wycheproof Boundary, Nonce/Tag, & CMT-4 Key-Commitment Traps** —
//!    `AES-256-GCM-SIV` (`0x0101`), `XChaCha20-SIV` (`0x0102`), `XChaCha20-Poly1305` (`0x0103`),
//!    `AES-256-GCM` (`0x0301`), `AEGIS-256` (`0x0114`), plus `0x0112`/`0x0113`/`0x0201`:
//!    official spec KATs, empty-plaintext tag tampers, 1-bit & NUL-byte AAD flips, truncated
//!    and extended tags, bad nonce lengths, non-block-aligned boundaries, cross-suite replay,
//!    CMT-4 key commitment, and zeroize-on-error in-place verification.
//!
//! **Golden-digest methodology:** compact outputs (shared secrets, 32/64-byte keys, tags) are
//! asserted verbatim in hex; multi-kilobyte PQ keys, ciphertexts, and signatures are pinned via
//! exact `SHA3-512` golden digests computed over their complete canonical wire bytes to detect
//! any 1-bit regression without bloating source files.

#![forbid(unsafe_code)]

use std::fmt::Write as _;

use ctai_aead::{
    AeadSession, aes_gcm_siv_open_detached, aes_gcm_siv_seal_detached, open_aes256_gcm_detached,
    open_detached, raw_aegis256_decrypt_in_place_256, raw_aegis256_encrypt_in_place,
    seal_aes256_gcm_detached, seal_detached, xchacha20_siv_open_detached,
    xchacha20_siv_seal_detached, xchacha20poly1305_open_detached, xchacha20poly1305_seal_detached,
};
use ctai_combiners::kem_combiner::{
    HybridKemSuite, encapsulate, keygen_from_seed, parse_encapsulation_key,
};
use ctai_combiners::rfc10073::Rfc10073MlDsa65Ed25519;
use ctai_combiners::sig_combiner::{
    CompositeSigSuite, MAX_SIG_CONTEXT_BYTES, SigDomain, sig_keygen_from_seed, sign_message,
    verify_message,
};
use ctai_combiners::xwing::XWingKem;
use ctai_primitives::drbg::{CtaiDrbg, EntropySource};
use ctai_primitives::hash::{Kmac256Hasher, Shake256Hasher, sha3_512};
use ctai_primitives::kem::dh_kem::{X448DhKem, X25519DhKem};
use ctai_primitives::kem::frodokem::{
    FRODO1344_CT_BYTES, FRODO1344_MU_BYTES, FRODO1344_PK_BYTES, FRODO1344_SALT_BYTES,
    FRODO1344_SEED_BYTES, Frodo1344ExpandedKey, FrodoKem1344Shake,
};
use ctai_primitives::kem::ml_kem::{
    MLKEM_ENCAP_RAND_BYTES, MLKEM_SEED_BYTES, MLKEM768_CT_BYTES, MLKEM768_PK_BYTES,
    MLKEM1024_CT_BYTES, MLKEM1024_PK_BYTES, MlKem768ExpandedKey, MlKem768Kem, MlKem1024ExpandedKey,
    MlKem1024Kem,
};
use ctai_primitives::sig::ed25519::{
    ED25519_SEED_BYTES, ED25519_SIG_BYTES, ED25519_VK_BYTES, Ed25519Sig,
};
use ctai_primitives::sig::ml_dsa::{
    MLDSA_MAX_CONTEXT_BYTES, MLDSA_SEED_BYTES, MLDSA_SIGN_RAND_BYTES, MLDSA65_SIG_BYTES,
    MLDSA65_VK_BYTES, MLDSA87_SIG_BYTES, MLDSA87_VK_BYTES, MlDsa65Sig, MlDsa87Sig,
};
use ctai_primitives::sig::slh_dsa::{
    SLHDSA_MAX_CONTEXT_BYTES, SLHDSA256_SEED_BYTES, SLHDSA256_VK_BYTES, SLHDSA256F_SIG_BYTES,
    SLHDSA256S_SIG_BYTES, SlhDsaShake256fPreparedKey, SlhDsaShake256fSig,
    SlhDsaShake256sPreparedKey, SlhDsaShake256sSig,
};
use ctai_primitives::{
    AlgId, Cnsa2Strict, CtaiError, CtaiInteropXWing, CtaiSovereignBalanced, CtaiSovereignMaxFrodo,
    CtaiSovereignMaxHqc, CtaiSovereignStreamAegis, CtaiSovereignTurboMrae,
    CtaiSovereignTurboSwMrae, DecapsulationSeed, SigningSeed, Suite,
};

struct DeterministicEntropy(u8);

impl EntropySource for DeterministicEntropy {
    fn fill_entropy(&mut self, dest: &mut [u8]) -> Result<(), CtaiError> {
        for (i, b) in dest.iter_mut().enumerate() {
            *b = self.0.wrapping_add(i as u8).wrapping_mul(37);
        }
        self.0 = self.0.wrapping_add(13);
        Ok(())
    }
}

fn hex_to_vec(hex: &str) -> Result<Vec<u8>, CtaiError> {
    let clean: Vec<u8> = hex.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if !clean.len().is_multiple_of(2) {
        return Err(CtaiError::MalformedHeader);
    }
    let mut out = Vec::with_capacity(clean.len() / 2);
    let (chunks, _) = clean.as_chunks::<2>();
    for &[h, l] in chunks {
        let hi = char::from(h)
            .to_digit(16)
            .ok_or(CtaiError::MalformedHeader)?;
        let lo = char::from(l)
            .to_digit(16)
            .ok_or(CtaiError::MalformedHeader)?;
        out.push(((hi << 4) | lo) as u8);
    }
    Ok(out)
}

fn hex_array<const N: usize>(hex: &str) -> Result<[u8; N], CtaiError> {
    let v = hex_to_vec(hex)?;
    v.try_into().map_err(|_| CtaiError::InvalidKeyLength)
}

fn to_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn sha3_512_hex(data: &[u8]) -> String {
    to_hex(&sha3_512(data))
}

/// Decodes a 12-bit FIPS 203 `ByteEncode_12` coefficient at `coeff_idx`.
fn get_mlkem_coeff_12(ek: &[u8], coeff_idx: usize) -> Option<u16> {
    let pair = coeff_idx / 2;
    let base = pair.checked_mul(3)?;
    let b0 = u16::from(*ek.get(base)?);
    let b1 = u16::from(*ek.get(base.checked_add(1)?)?);
    let b2 = u16::from(*ek.get(base.checked_add(2)?)?);
    if coeff_idx.is_multiple_of(2) {
        Some(b0 | ((b1 & 0x0F) << 8))
    } else {
        Some((b1 >> 4) | (b2 << 4))
    }
}

/// Encodes a 12-bit FIPS 203 `ByteEncode_12` coefficient (`0..=4095`) at `coeff_idx`.
fn set_mlkem_coeff_12(ek: &mut [u8], coeff_idx: usize, val: u16) -> Result<(), CtaiError> {
    let pair = coeff_idx / 2;
    let base = pair.checked_mul(3).ok_or(CtaiError::MalformedHeader)?;
    let v = val & 0x0FFF;
    if coeff_idx.is_multiple_of(2) {
        let s0 = ek.get_mut(base).ok_or(CtaiError::MalformedHeader)?;
        *s0 = (v & 0xFF) as u8;
        let s1 = ek
            .get_mut(base.checked_add(1).ok_or(CtaiError::MalformedHeader)?)
            .ok_or(CtaiError::MalformedHeader)?;
        *s1 = (*s1 & 0xF0) | (((v >> 8) & 0x0F) as u8);
    } else {
        let s1 = ek
            .get_mut(base.checked_add(1).ok_or(CtaiError::MalformedHeader)?)
            .ok_or(CtaiError::MalformedHeader)?;
        *s1 = (*s1 & 0x0F) | (((v & 0x0F) << 4) as u8);
        let s2 = ek
            .get_mut(base.checked_add(2).ok_or(CtaiError::MalformedHeader)?)
            .ok_or(CtaiError::MalformedHeader)?;
        *s2 = ((v >> 4) & 0xFF) as u8;
    }
    Ok(())
}

/// Computes exact FIPS 203 §6.3 implicit-rejection shared secret `J(z || c) = SHAKE256(z || c, 32)`.
fn fips203_expected_implicit_reject(seed: &[u8; MLKEM_SEED_BYTES], ct: &[u8]) -> [u8; 32] {
    let (_d, z) = seed.split_at(32);
    let mut xof = Shake256Hasher::new();
    xof.update(z);
    xof.update(ct);
    let mut out = [0u8; 32];
    xof.finalize_xof(&mut out);
    out
}

/// Computes exact CTQC `SPEC.md` §2.2 DH-KEM constant-time implicit rejection secret:
/// `KMAC256(reject_seed, u16be(alg_id) || u32be(|ct|) || ct, out.len(), "CTAI-DH-REJ-v1")`.
fn expected_dh_implicit_reject(
    alg_id: AlgId,
    reject_seed: &[u8; 32],
    ct: &[u8],
    out: &mut [u8],
) -> Result<(), CtaiError> {
    let mut kmac = Kmac256Hasher::new(reject_seed, b"CTAI-DH-REJ-v1")?;
    kmac.update(&alg_id.to_be_bytes());
    let ct_len = u32::try_from(ct.len()).map_err(|_| CtaiError::InvalidKeyLength)?;
    kmac.update(&ct_len.to_be_bytes());
    kmac.update(ct);
    kmac.finalize(out);
    Ok(())
}

/// Adds two 256-bit little-endian unsigned integers, returning `(sum, carry)`.
fn add_le_256(a: &[u8; 32], b: &[u8; 32]) -> ([u8; 32], bool) {
    let mut out = [0u8; 32];
    let mut carry = 0u16;
    for ((dst, &x), &y) in out.iter_mut().zip(a.iter()).zip(b.iter()) {
        let sum = u16::from(x) + u16::from(y) + carry;
        *dst = (sum & 0xFF) as u8;
        carry = sum >> 8;
    }
    (out, carry != 0)
}

/// Locates the byte offset of a component public key payload inside a canonical wire
/// `EncapsulationKey<S>`: `suite_id[2] || epoch[4] || repeat(alg_id[2] || len[4] || pk[len])`.
fn find_composite_ek_component_offset(wire: &[u8], target_alg: AlgId) -> Option<(usize, usize)> {
    let mut pos = 6usize;
    while pos < wire.len() {
        let alg_bytes: [u8; 2] = wire.get(pos..pos.checked_add(2)?)?.try_into().ok()?;
        let len_bytes: [u8; 4] = wire
            .get(pos.checked_add(2)?..pos.checked_add(6)?)?
            .try_into()
            .ok()?;
        let alg = AlgId::from_u16(u16::from_be_bytes(alg_bytes)).ok()?;
        let len = usize::try_from(u32::from_be_bytes(len_bytes)).ok()?;
        let payload_start = pos.checked_add(6)?;
        let payload_end = payload_start.checked_add(len)?;
        if payload_end > wire.len() {
            return None;
        }
        if alg == target_alg {
            return Some((payload_start, len));
        }
        pos = payload_end;
    }
    None
}

// =============================================================================
// Category 1 — NIST FIPS 203 (ML-KEM-768 & ML-KEM-1024)
// C2SP/CCTV `modulus/` Traps, FO Implicit Rejection, & Multi-Lineage Vectors
// =============================================================================

#[test]
fn cat1_fips203_mlkem_768_and_1024_cross_lineage_kat_and_fo_implicit_rejection()
-> Result<(), CtaiError> {
    // Independent cross-lineage FIPS 203 deterministic vectors verified bit-for-bit against
    // BOTH OpenSSL 3.5.10 (C, EVP_PKEY_fromdata "seed" + EVP_PKEY_encapsulate "ikme")
    // AND Botan 3.12.0 (C++, ML_KEM_PrivateKey + FixedBytesRNG) on seed=[0x33;64], m=[0x44;32].
    const MLKEM768_PK_SHA3_512: &str = "5969fcbdbf3524f4ef0a02fb14a986aa4f80c0f802bff26e3c424c91844c76b8e6d197080e83fdf70a4730ba9334a46560d043eb5085ef05520bea36dded70c8";
    const MLKEM768_CT_SHA3_512: &str = "f09c3ded0150dbe87589d74c724a025883f51ca256b2e8cef6f357c67e82c0204ed7f3309ab77e88b1bce863199bc32454eac6a5b8cbd8dae007f7cd4d88f26f";
    const MLKEM768_SS_HEX: &str =
        "fdfc2cd67e4f77aeeaa852bb2222537e6e0293046b73033a8eebebf106ee698c";

    const MLKEM1024_PK_SHA3_512: &str = "f3793ddbb183552b9ac508b5d5985fffc4459df7c05ba0b83550b5c88c28c82e0cf561758293e150c3c6a6dc07d9c987c3f9658285f9b0c30c4b6f0dd67daab2";
    const MLKEM1024_CT_SHA3_512: &str = "9b051e375d14e365765ae7a56ed5c4528ee6e44aab86366c5ce93a9743c3e19ffe2232aa3d3d1141fa8c53b8382b639d24d06d41942cd6fe98d27413e845f796";
    const MLKEM1024_SS_HEX: &str =
        "92043edf0686b4e22f0cae47a7c3e8ae4ed8948e82d56a981221ddd5202718fa";

    let seed = [0x33u8; MLKEM_SEED_BYTES];
    let rand = [0x44u8; MLKEM_ENCAP_RAND_BYTES];

    // ML-KEM-768
    let pk768 = MlKem768Kem::public_key_from_seed(&seed);
    assert_eq!(pk768.len(), MLKEM768_PK_BYTES);
    assert_eq!(sha3_512_hex(&pk768), MLKEM768_PK_SHA3_512);
    let (ct768, ss768) = MlKem768Kem::encapsulate_deterministic(&pk768, &rand)?;
    assert_eq!(ct768.len(), MLKEM768_CT_BYTES);
    assert_eq!(sha3_512_hex(&ct768), MLKEM768_CT_SHA3_512);
    assert_eq!(to_hex(&ss768), MLKEM768_SS_HEX);

    let exp768 = MlKem768ExpandedKey::from_seed(&seed);
    assert_eq!(MlKem768Kem::decapsulate_from_seed(&seed, &ct768)?, ss768);
    assert_eq!(exp768.decapsulate(&ct768)?, ss768);

    // 1-bit ciphertext tamper at start, middle, and final byte -> exact FIPS 203 J(z || c)
    for offset in [0usize, MLKEM768_CT_BYTES / 2, MLKEM768_CT_BYTES - 1] {
        let mut tampered = ct768.clone();
        let slot = tampered.get_mut(offset).ok_or(CtaiError::MalformedHeader)?;
        *slot ^= 0x01;
        let expected_rej = fips203_expected_implicit_reject(&seed, &tampered);
        let ss_rej_seed = MlKem768Kem::decapsulate_from_seed(&seed, &tampered)?;
        let ss_rej_exp = exp768.decapsulate(&tampered)?;
        assert_ne!(ss_rej_seed, ss768);
        assert_ne!(ss_rej_seed, [0u8; 32]);
        assert_eq!(ss_rej_seed, expected_rej);
        assert_eq!(ss_rej_exp, expected_rej);
    }

    // ML-KEM-1024
    let pk1024 = MlKem1024Kem::public_key_from_seed(&seed);
    assert_eq!(pk1024.len(), MLKEM1024_PK_BYTES);
    assert_eq!(sha3_512_hex(&pk1024), MLKEM1024_PK_SHA3_512);
    let (ct1024, ss1024) = MlKem1024Kem::encapsulate_deterministic(&pk1024, &rand)?;
    assert_eq!(ct1024.len(), MLKEM1024_CT_BYTES);
    assert_eq!(sha3_512_hex(&ct1024), MLKEM1024_CT_SHA3_512);
    assert_eq!(to_hex(&ss1024), MLKEM1024_SS_HEX);

    let exp1024 = MlKem1024ExpandedKey::from_seed(&seed);
    assert_eq!(MlKem1024Kem::decapsulate_from_seed(&seed, &ct1024)?, ss1024);
    assert_eq!(exp1024.decapsulate(&ct1024)?, ss1024);

    for offset in [0usize, MLKEM1024_CT_BYTES / 2, MLKEM1024_CT_BYTES - 1] {
        let mut tampered = ct1024.clone();
        let slot = tampered.get_mut(offset).ok_or(CtaiError::MalformedHeader)?;
        *slot ^= 0x80;
        let expected_rej = fips203_expected_implicit_reject(&seed, &tampered);
        let ss_rej_seed = MlKem1024Kem::decapsulate_from_seed(&seed, &tampered)?;
        let ss_rej_exp = exp1024.decapsulate(&tampered)?;
        assert_ne!(ss_rej_seed, ss1024);
        assert_ne!(ss_rej_seed, [0u8; 32]);
        assert_eq!(ss_rej_seed, expected_rej);
        assert_eq!(ss_rej_exp, expected_rej);
    }

    Ok(())
}

#[test]
fn cat1_c2sp_cctv_mlkem_modulus_non_reduced_coefficient_rejection() -> Result<(), CtaiError> {
    // FIPS 203 §7.2 encapsulation key modulus check (C2SP/CCTV `ML-KEM/modulus/`):
    // Every 12-bit coefficient in t_hat MUST satisfy 0 <= c < q = 3329.
    // Boundary values: 3328 (q-1) valid; 3329 (q), 3330 (q+1), 4095 (0xFFF) MUST fail closed.
    let seed = [0x51u8; MLKEM_SEED_BYTES];
    let rand = [0x62u8; MLKEM_ENCAP_RAND_BYTES];

    // 1. Direct ML-KEM-768 (768 coefficients across bytes 0..1152)
    let valid_pk768 = MlKem768Kem::public_key_from_seed(&seed);
    for coeff_idx in [0usize, 1, 383, 384, 766, 767] {
        let mut max_valid = valid_pk768.clone();
        set_mlkem_coeff_12(&mut max_valid, coeff_idx, 3328)?;
        assert_eq!(get_mlkem_coeff_12(&max_valid, coeff_idx), Some(3328));
        assert!(MlKem768Kem::encapsulate_deterministic(&max_valid, &rand).is_ok());

        for bad_val in [3329u16, 3330, 3840, 4095] {
            let mut bad_pk = valid_pk768.clone();
            set_mlkem_coeff_12(&mut bad_pk, coeff_idx, bad_val)?;
            assert_eq!(get_mlkem_coeff_12(&bad_pk, coeff_idx), Some(bad_val));
            assert_eq!(
                MlKem768Kem::encapsulate_deterministic(&bad_pk, &rand),
                Err(CtaiError::InvalidKeyLength),
                "ML-KEM-768 failed to reject coeff[{coeff_idx}] = {bad_val}"
            );
        }
    }

    // 2. Direct ML-KEM-1024 (1024 coefficients across bytes 0..1536)
    let valid_pk1024 = MlKem1024Kem::public_key_from_seed(&seed);
    for coeff_idx in [0usize, 1, 511, 512, 1022, 1023] {
        let mut max_valid = valid_pk1024.clone();
        set_mlkem_coeff_12(&mut max_valid, coeff_idx, 3328)?;
        assert_eq!(get_mlkem_coeff_12(&max_valid, coeff_idx), Some(3328));
        assert!(MlKem1024Kem::encapsulate_deterministic(&max_valid, &rand).is_ok());

        for bad_val in [3329u16, 3330, 3840, 4095] {
            let mut bad_pk = valid_pk1024.clone();
            set_mlkem_coeff_12(&mut bad_pk, coeff_idx, bad_val)?;
            assert_eq!(get_mlkem_coeff_12(&bad_pk, coeff_idx), Some(bad_val));
            assert_eq!(
                MlKem1024Kem::encapsulate_deterministic(&bad_pk, &rand),
                Err(CtaiError::InvalidKeyLength),
                "ML-KEM-1024 failed to reject coeff[{coeff_idx}] = {bad_val}"
            );
        }
    }

    // 3. Composite suites via `parse_encapsulation_key` + `encapsulate`:
    //    Inject exact q = 3329 at index 0, middle, and final coefficient inside the
    //    ML-KEM component wire payload and confirm encapsulation fails closed.
    fn check_composite_modulus_rejection<S: HybridKemSuite>(
        mlkem_alg: AlgId,
        coeff_indices: &[usize],
    ) -> Result<(), CtaiError> {
        let mut rng = CtaiDrbg::new_from_entropy(DeterministicEntropy(7))?;
        let dk_seed = DecapsulationSeed::<S>::from_seed([0x73u8; 64], 1);
        let ek = keygen_from_seed(&dk_seed)?;
        let (offset, len) = find_composite_ek_component_offset(ek.as_wire_bytes(), mlkem_alg)
            .ok_or(CtaiError::MalformedHeader)?;

        for &coeff_idx in coeff_indices {
            let mut wire = ek.as_wire_bytes().to_vec();
            let comp_slice = wire
                .get_mut(offset..offset.checked_add(len).ok_or(CtaiError::MalformedHeader)?)
                .ok_or(CtaiError::MalformedHeader)?;
            set_mlkem_coeff_12(comp_slice, coeff_idx, 3329)?;

            match parse_encapsulation_key::<S>(&wire) {
                Err(CtaiError::InvalidKeyLength) => {
                    // Rejecting eagerly at parse time is also valid fail-closed behavior.
                }
                Ok(parsed) => {
                    assert_eq!(
                        encapsulate(&parsed, &mut rng).err(),
                        Some(CtaiError::InvalidKeyLength),
                        "suite {} failed to reject non-reduced ML-KEM coeff[{coeff_idx}]=3329",
                        S::NAME
                    );
                }
                Err(other) => {
                    return Err(other);
                }
            }
        }
        Ok(())
    }

    check_composite_modulus_rejection::<CtaiSovereignMaxFrodo>(AlgId::MlKem1024, &[0, 512, 1023])?;
    check_composite_modulus_rejection::<CtaiInteropXWing>(AlgId::MlKem768, &[0, 384, 767])?;
    check_composite_modulus_rejection::<Cnsa2Strict>(AlgId::MlKem1024, &[0, 512, 1023])?;

    Ok(())
}

// =============================================================================
// Category 2 — NIST FIPS 204 (ML-DSA-65 & ML-DSA-87)
// C2SP/CCTV `strcmp/` NUL-Byte Traps, Context Limits, & Malleability
// =============================================================================

#[test]
fn cat2_fips204_mldsa_65_and_87_cross_lineage_kats_nul_traps_and_boundaries()
-> Result<(), CtaiError> {
    // Independent cross-lineage FIPS 204 deterministic vectors (rand = [0u8; 32]) cross-checked
    // against OpenSSL 3.5.10 (deterministic empty/NUL/255-byte context) on seed = [0x12; 32]
    // and pinned via SHA3-512 golden digests of the full wire outputs (Botan 3.12.0 cross-checks
    // randomized empty-context ML-DSA sign/verify interoperability separately).
    const MLDSA65_VK_SHA3_512: &str = "0c09d1f3e4861083dda7c65ea01b64ec9cd89ed3f88fbb74c0ea6ed6a0d8da06573946f192695a43ad50fe3b80c06206cbd2ddb8a742786ebcf00152eb04dfbb";
    const MLDSA65_SIG_EMPTY_SHA3_512: &str = "ea1b045aae1e7fc565325fbefb4395fa0c8ffa6d7f7528d0675c057dd5d43cbcefb460be10fcc479ca6101e5da7a611ffb1ca2748ed1e303796ce3ade120ca84";
    const MLDSA65_SIG_NUL_SHA3_512: &str = "847d77acda4ba0a9e68153cbb6b341b119d18930c4d3bba920f1d5b1bee930d02fd8d32f822fb54453b2356ea215ac25fc6864292bf0b8a38c61ea028a52e618";
    const MLDSA65_SIG_CTX255_SHA3_512: &str = "9eb9fec7c7d30b47581595e4be08e8d6c76dc0e698f5993b220b59658c0da6f5d5bc7e8ac95b165da4fb83e60c311155da2706db55a7addc6928cf73c1fc15ec";

    const MLDSA87_VK_SHA3_512: &str = "a09ecedffc3e0524865df4c76a0f8bbb642e1ac6f706f7f99c1e9d8adc40adc9e06edf2d6d45d5a316be4b54649cfbabeaaec2c87272da75d106f3124688db88";
    const MLDSA87_SIG_EMPTY_SHA3_512: &str = "12577d70b31f7cc0486f83d6dbbffb56845ef26ff0f9f7965c0e97c49d4fed3e8de9976cdbfc21b7cf4f3be7a9edb6ae84c591065acc31bb0b28306e092a8b58";
    const MLDSA87_SIG_NUL_SHA3_512: &str = "14c185f460ddea57da7d9d638b8cd3909f884e65efa123d7905e4f9357e430d1213fdc2385ee54b69788a41a1c99d6938e0e59ecfc94d71db58969508fe826c1";
    const MLDSA87_SIG_CTX255_SHA3_512: &str = "ce338168d3f6aff0805ef1bc69f0a857f81f9c7547722a747c772ed86529db748dab66bf7a9aab265e6680a35f3a0206e30903ccf7b52b9799ee41d12d937895";

    let seed = [0x12u8; MLDSA_SEED_BYTES];
    let det_rand = [0u8; MLDSA_SIGN_RAND_BYTES];
    let msg_kat = b"ctqc-mldsa-kat";
    let msg_nul_a = b"prefix\x00suffix_a";
    let msg_nul_b = b"prefix\x00suffix_b";
    let ctx_nul_a = b"ctx\x00a";
    let ctx_nul_b = b"ctx\x00b";

    let mut ctx_255 = [0u8; MLDSA_MAX_CONTEXT_BYTES];
    for (i, b) in ctx_255.iter_mut().enumerate() {
        *b = ((i * 7 + 1) & 0xFF) as u8;
    }
    if let Some(slot) = ctx_255.get_mut(10) {
        *slot = 0x00;
    }
    let ctx_255_all_nul = [0u8; MLDSA_MAX_CONTEXT_BYTES];
    let ctx_256 = [0x41u8; MLDSA_MAX_CONTEXT_BYTES + 1];

    // --- ML-DSA-65 ---
    let vk65 = MlDsa65Sig::verifying_key_from_seed(&seed);
    assert_eq!(vk65.len(), MLDSA65_VK_BYTES);
    assert_eq!(sha3_512_hex(&vk65), MLDSA65_VK_SHA3_512);

    let sig65_empty = MlDsa65Sig::sign_deterministic(&seed, msg_kat, b"", &det_rand)?;
    assert_eq!(sig65_empty.len(), MLDSA65_SIG_BYTES);
    assert_eq!(sha3_512_hex(&sig65_empty), MLDSA65_SIG_EMPTY_SHA3_512);
    MlDsa65Sig::verify(&vk65, msg_kat, b"", &sig65_empty)?;

    // C2SP/CCTV `strcmp/` NUL-byte traps in BOTH message and ctx
    let sig65_nul = MlDsa65Sig::sign_deterministic(&seed, msg_nul_a, ctx_nul_a, &det_rand)?;
    assert_eq!(sha3_512_hex(&sig65_nul), MLDSA65_SIG_NUL_SHA3_512);
    MlDsa65Sig::verify(&vk65, msg_nul_a, ctx_nul_a, &sig65_nul)?;
    for bad_msg in [msg_nul_b.as_slice(), b"prefix\x00", b"prefix", b"\x00", b""] {
        assert_eq!(
            MlDsa65Sig::verify(&vk65, bad_msg, ctx_nul_a, &sig65_nul),
            Err(CtaiError::AuthenticationFailed)
        );
    }
    for bad_ctx in [ctx_nul_b.as_slice(), b"ctx\x00", b"ctx", b"\x00", b""] {
        assert_eq!(
            MlDsa65Sig::verify(&vk65, msg_nul_a, bad_ctx, &sig65_nul),
            Err(CtaiError::AuthenticationFailed)
        );
    }

    // Exact FIPS 204 context boundary: 255 accepted (mixed-NUL & all-NUL), 256 rejected
    let sig65_255 = MlDsa65Sig::sign_deterministic(&seed, msg_nul_a, &ctx_255, &det_rand)?;
    assert_eq!(sha3_512_hex(&sig65_255), MLDSA65_SIG_CTX255_SHA3_512);
    MlDsa65Sig::verify(&vk65, msg_nul_a, &ctx_255, &sig65_255)?;

    let sig65_255_nul =
        MlDsa65Sig::sign_deterministic(&seed, b"\x00", &ctx_255_all_nul, &det_rand)?;
    MlDsa65Sig::verify(&vk65, b"\x00", &ctx_255_all_nul, &sig65_255_nul)?;
    assert_eq!(
        MlDsa65Sig::verify(&vk65, b"", &ctx_255_all_nul, &sig65_255_nul),
        Err(CtaiError::AuthenticationFailed)
    );
    assert_eq!(
        MlDsa65Sig::sign_deterministic(&seed, msg_nul_a, &ctx_256, &det_rand),
        Err(CtaiError::InvalidKeyLength)
    );
    assert_eq!(
        MlDsa65Sig::verify(&vk65, msg_nul_a, &ctx_256, &sig65_255),
        Err(CtaiError::AuthenticationFailed)
    );

    // Signature truncation, trailing byte, commitment/norm/hint corruption
    for cut in [0usize, 32, MLDSA65_SIG_BYTES - 1] {
        let trunc = sig65_nul.get(..cut).ok_or(CtaiError::MalformedHeader)?;
        assert_eq!(
            MlDsa65Sig::verify(&vk65, msg_nul_a, ctx_nul_a, trunc),
            Err(CtaiError::AuthenticationFailed)
        );
    }
    for tail in [0x00u8, 0xFF] {
        let mut ext = sig65_nul.clone();
        ext.push(tail);
        assert_eq!(
            MlDsa65Sig::verify(&vk65, msg_nul_a, ctx_nul_a, &ext),
            Err(CtaiError::AuthenticationFailed)
        );
    }
    // Corrupt c_tilde (byte 0), z-norm region (middle), and hint section (final omega+k = 61 B)
    for (idx, mask) in [
        (0usize, 0x01u8),
        (MLDSA65_SIG_BYTES / 2, 0x80),
        (MLDSA65_SIG_BYTES - 1, 0xFF),
    ] {
        let mut corrupted = sig65_nul.clone();
        if let Some(b) = corrupted.get_mut(idx) {
            *b ^= mask;
        }
        assert_eq!(
            MlDsa65Sig::verify(&vk65, msg_nul_a, ctx_nul_a, &corrupted),
            Err(CtaiError::AuthenticationFailed)
        );
    }
    // Malformed hint block: fill entire ML-DSA-65 hint trailer (omega+k = 55+6 = 61 B) with 0xFF
    let mut bad_hint65 = sig65_nul.clone();
    if let Some(hint_tail) = bad_hint65.get_mut(MLDSA65_SIG_BYTES - 61..) {
        hint_tail.fill(0xFF);
    }
    assert_eq!(
        MlDsa65Sig::verify(&vk65, msg_nul_a, ctx_nul_a, &bad_hint65),
        Err(CtaiError::AuthenticationFailed)
    );

    // --- ML-DSA-87 ---
    let vk87 = MlDsa87Sig::verifying_key_from_seed(&seed);
    assert_eq!(vk87.len(), MLDSA87_VK_BYTES);
    assert_eq!(sha3_512_hex(&vk87), MLDSA87_VK_SHA3_512);

    let sig87_empty = MlDsa87Sig::sign_deterministic(&seed, msg_kat, b"", &det_rand)?;
    assert_eq!(sig87_empty.len(), MLDSA87_SIG_BYTES);
    assert_eq!(sha3_512_hex(&sig87_empty), MLDSA87_SIG_EMPTY_SHA3_512);
    MlDsa87Sig::verify(&vk87, msg_kat, b"", &sig87_empty)?;

    let sig87_nul = MlDsa87Sig::sign_deterministic(&seed, msg_nul_a, ctx_nul_a, &det_rand)?;
    assert_eq!(sha3_512_hex(&sig87_nul), MLDSA87_SIG_NUL_SHA3_512);
    MlDsa87Sig::verify(&vk87, msg_nul_a, ctx_nul_a, &sig87_nul)?;
    assert_eq!(
        MlDsa87Sig::verify(&vk87, msg_nul_b, ctx_nul_a, &sig87_nul),
        Err(CtaiError::AuthenticationFailed)
    );
    assert_eq!(
        MlDsa87Sig::verify(&vk87, msg_nul_a, ctx_nul_b, &sig87_nul),
        Err(CtaiError::AuthenticationFailed)
    );
    assert_eq!(
        MlDsa87Sig::verify(&vk87, b"prefix", ctx_nul_a, &sig87_nul),
        Err(CtaiError::AuthenticationFailed)
    );
    assert_eq!(
        MlDsa87Sig::verify(&vk87, msg_nul_a, b"ctx", &sig87_nul),
        Err(CtaiError::AuthenticationFailed)
    );

    let sig87_255 = MlDsa87Sig::sign_deterministic(&seed, msg_nul_a, &ctx_255, &det_rand)?;
    assert_eq!(sha3_512_hex(&sig87_255), MLDSA87_SIG_CTX255_SHA3_512);
    MlDsa87Sig::verify(&vk87, msg_nul_a, &ctx_255, &sig87_255)?;

    assert_eq!(
        MlDsa87Sig::sign_deterministic(&seed, msg_nul_a, &ctx_256, &det_rand),
        Err(CtaiError::InvalidKeyLength)
    );
    assert_eq!(
        MlDsa87Sig::verify(&vk87, msg_nul_a, &ctx_256, &sig87_255),
        Err(CtaiError::AuthenticationFailed)
    );

    for cut in [0usize, 64, MLDSA87_SIG_BYTES - 1] {
        let trunc = sig87_nul.get(..cut).ok_or(CtaiError::MalformedHeader)?;
        assert_eq!(
            MlDsa87Sig::verify(&vk87, msg_nul_a, ctx_nul_a, trunc),
            Err(CtaiError::AuthenticationFailed)
        );
    }
    let mut ext87 = sig87_nul.clone();
    ext87.push(0x00);
    assert_eq!(
        MlDsa87Sig::verify(&vk87, msg_nul_a, ctx_nul_a, &ext87),
        Err(CtaiError::AuthenticationFailed)
    );
    // Malformed ML-DSA-87 hint trailer (omega+k = 75+8 = 83 B)
    let mut bad_hint87 = sig87_nul.clone();
    if let Some(hint_tail) = bad_hint87.get_mut(MLDSA87_SIG_BYTES - 83..) {
        hint_tail.fill(0xFF);
    }
    assert_eq!(
        MlDsa87Sig::verify(&vk87, msg_nul_a, ctx_nul_a, &bad_hint87),
        Err(CtaiError::AuthenticationFailed)
    );

    Ok(())
}

// =============================================================================
// Category 3 — NIST FIPS 205 (SLH-DSA-SHAKE-256f & SLH-DSA-SHAKE-256s)
// Owned Fast Engine Dual-Lineage Cross-Verification & NUL-Byte Traps
// =============================================================================

#[test]
fn cat3_fips205_slhdsa_shake256f_and_256s_multi_lineage_and_nul_ctx_traps() -> Result<(), CtaiError>
{
    // Independent FIPS 205 deterministic vectors (opt_rand = None) cross-checked byte-for-byte
    // against OpenSSL 3.5.10 (C) and the `slh-dsa 0.2.0` Rust crate across empty, NUL-embedded,
    // and 255-byte contexts on seed = [0x5A; 96], pinned via SHA3-512 golden digests of the full
    // signature bytes (Botan 3.12.0 cross-checks randomized empty-context SLH-DSA separately).
    const SLH256F_VK_HEX: &str = "5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a002bd235d96a34d3fea7a7635db4912c848fc3ebbcfbd136c05a14602bce6775";
    const SLH256F_SIG_EMPTY_SHA3_512: &str = "56557275e9c7fa06ea2f92425ba47da19b33d161abae6ed9c91b6187580ce102c7f5e250a87925349ea4712f6ac1ec1a7636d021b3f5e9dc8dcc417946ba6571";
    const SLH256F_SIG_NUL_SHA3_512: &str = "6f144610a81766c9b87576620cecb09646e6e9fce449ddcb2be8169df875709cb7d62154899ea8f0327b4103eeda3c3dc6f1fb8a419bb0ce42d82c5e613e60b9";
    const SLH256F_SIG_CTX255_SHA3_512: &str = "3f29d20383cf7ac1b69d2c3772c35edff4f882df779d831fa348e5f553398de1c9a1b449d6989cdfa015418faefe336fdd291264750921822d8270bed85d3854";

    const SLH256S_VK_HEX: &str = "5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a139ee5246a71ccd7ba1aab4e95c2b2be0bfb15f725aeda0eeb3ef7a252c871e3";
    const SLH256S_SIG_EMPTY_SHA3_512: &str = "6dd44df58e3a2e13b611c5973a5648cd07296346c48be91b586043aecc10f22b0f3a50d5150b560dd96b440de6a5147a554e30ced8f902151c6820fdfa511412";
    const SLH256S_SIG_NUL_SHA3_512: &str = "7636444473b6ff9a34bf0daa48f254bc952cd4ddb810db4a6c376caa593a4c300ff9913be178b04fa55e64b9c8bd0ee121a20bd1407f0d4527ddd3ee571217c4";
    const SLH256S_SIG_CTX255_SHA3_512: &str = "f4d273d0a902da1cdf9d60e87ad6e11dbee7df1e057454c040bb7daeb171a33104177e72d38c4ab9934f94552c5a3f650feb870b4ed24b347089a7d4aaed6657";

    let seed = [0x5Au8; SLHDSA256_SEED_BYTES];
    let msg = b"ctqc-fips205-byte-for-byte-oracle-check";
    let ctx_nul_b = b"a\x00b";
    let ctx_nul_c = b"a\x00c";
    let mut ctx_255 = [0u8; SLHDSA_MAX_CONTEXT_BYTES];
    for (i, b) in ctx_255.iter_mut().enumerate() {
        *b = ((i * 7 + 1) & 0xFF) as u8;
    }
    if let Some(slot) = ctx_255.get_mut(10) {
        *slot = 0x00;
    }
    let ctx_256 = [0x55u8; SLHDSA_MAX_CONTEXT_BYTES + 1];

    // --- SLH-DSA-SHAKE-256f ---
    let prep_f = SlhDsaShake256fPreparedKey::from_seed(&seed);
    let vk_f = SlhDsaShake256fSig::verifying_key_from_seed(&seed);
    assert_eq!(vk_f.len(), SLHDSA256_VK_BYTES);
    assert_eq!(&vk_f, prep_f.verifying_key_bytes());
    assert_eq!(to_hex(&vk_f), SLH256F_VK_HEX);

    let sig_f_empty = prep_f.sign_deterministic(msg, b"", None)?;
    assert_eq!(sig_f_empty.len(), SLHDSA256F_SIG_BYTES);
    assert_eq!(sha3_512_hex(&sig_f_empty), SLH256F_SIG_EMPTY_SHA3_512);
    SlhDsaShake256fSig::verify(&vk_f, msg, b"", &sig_f_empty)?;

    let sig_f_nul = prep_f.sign_deterministic(msg, ctx_nul_b, None)?;
    assert_eq!(sha3_512_hex(&sig_f_nul), SLH256F_SIG_NUL_SHA3_512);
    SlhDsaShake256fSig::verify(&vk_f, msg, ctx_nul_b, &sig_f_nul)?;
    for wrong_ctx in [ctx_nul_c.as_slice(), b"a\x00", b"a", b""] {
        assert_eq!(
            SlhDsaShake256fSig::verify(&vk_f, msg, wrong_ctx, &sig_f_nul),
            Err(CtaiError::AuthenticationFailed)
        );
    }

    let sig_f_255 = prep_f.sign_deterministic(msg, &ctx_255, None)?;
    assert_eq!(sha3_512_hex(&sig_f_255), SLH256F_SIG_CTX255_SHA3_512);
    SlhDsaShake256fSig::verify(&vk_f, msg, &ctx_255, &sig_f_255)?;

    // Exact FIPS 205 context limit (256 B MUST fail closed)
    assert_eq!(
        prep_f.sign_deterministic(msg, &ctx_256, None),
        Err(CtaiError::InvalidKeyLength)
    );
    assert_eq!(
        SlhDsaShake256fSig::verify(&vk_f, msg, &ctx_256, &sig_f_255),
        Err(CtaiError::AuthenticationFailed)
    );

    // NUL-byte message separation & signature bit-flip rejection
    let sig_f_msg_nul = prep_f.sign_deterministic(b"slh\x00a", ctx_nul_b, None)?;
    SlhDsaShake256fSig::verify(&vk_f, b"slh\x00a", ctx_nul_b, &sig_f_msg_nul)?;
    assert_eq!(
        SlhDsaShake256fSig::verify(&vk_f, b"slh\x00b", ctx_nul_b, &sig_f_msg_nul),
        Err(CtaiError::AuthenticationFailed)
    );
    let mut bad_sig_f = sig_f_empty.clone();
    if let Some(last) = bad_sig_f.last_mut() {
        *last ^= 0x01;
    }
    assert_eq!(
        SlhDsaShake256fSig::verify(&vk_f, msg, b"", &bad_sig_f),
        Err(CtaiError::AuthenticationFailed)
    );

    // --- SLH-DSA-SHAKE-256s ---
    let prep_s = SlhDsaShake256sPreparedKey::from_seed(&seed);
    let vk_s = SlhDsaShake256sSig::verifying_key_from_seed(&seed);
    assert_eq!(vk_s.len(), SLHDSA256_VK_BYTES);
    assert_eq!(&vk_s, prep_s.verifying_key_bytes());
    assert_eq!(to_hex(&vk_s), SLH256S_VK_HEX);

    let sig_s_empty = prep_s.sign_deterministic(msg, b"", None)?;
    assert_eq!(sig_s_empty.len(), SLHDSA256S_SIG_BYTES);
    assert_eq!(sha3_512_hex(&sig_s_empty), SLH256S_SIG_EMPTY_SHA3_512);
    SlhDsaShake256sSig::verify(&vk_s, msg, b"", &sig_s_empty)?;

    let sig_s_nul = prep_s.sign_deterministic(msg, ctx_nul_b, None)?;
    assert_eq!(sha3_512_hex(&sig_s_nul), SLH256S_SIG_NUL_SHA3_512);
    SlhDsaShake256sSig::verify(&vk_s, msg, ctx_nul_b, &sig_s_nul)?;
    for wrong_ctx in [ctx_nul_c.as_slice(), b"a\x00", b"a", b""] {
        assert_eq!(
            SlhDsaShake256sSig::verify(&vk_s, msg, wrong_ctx, &sig_s_nul),
            Err(CtaiError::AuthenticationFailed)
        );
    }

    let sig_s_255 = prep_s.sign_deterministic(msg, &ctx_255, None)?;
    assert_eq!(sha3_512_hex(&sig_s_255), SLH256S_SIG_CTX255_SHA3_512);
    SlhDsaShake256sSig::verify(&vk_s, msg, &ctx_255, &sig_s_255)?;

    assert_eq!(
        prep_s.sign_deterministic(msg, &ctx_256, None),
        Err(CtaiError::InvalidKeyLength)
    );
    assert_eq!(
        SlhDsaShake256sSig::verify(&vk_s, msg, &ctx_256, &sig_s_255),
        Err(CtaiError::AuthenticationFailed)
    );

    // Truncated and trailing-byte signatures rejected cleanly
    let trunc_s = sig_s_empty
        .get(..SLHDSA256S_SIG_BYTES - 1)
        .ok_or(CtaiError::MalformedHeader)?;
    assert_eq!(
        SlhDsaShake256sSig::verify(&vk_s, msg, b"", trunc_s),
        Err(CtaiError::AuthenticationFailed)
    );
    let mut ext_s = sig_s_empty;
    ext_s.push(0x00);
    assert_eq!(
        SlhDsaShake256sSig::verify(&vk_s, msg, b"", &ext_s),
        Err(CtaiError::AuthenticationFailed)
    );

    Ok(())
}

// =============================================================================
// Category 4 — RFC 7748 / RFC 8032 / Wycheproof Classical Curve Traps
// (`X25519`, `X448`, `Ed25519`)
// =============================================================================

#[test]
fn cat4_wycheproof_x25519_all_low_order_points_and_high_bit_masking() -> Result<(), CtaiError> {
    // RFC 7748 §6.1 Alice & Bob keypair
    let alice_sk =
        hex_array::<32>("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")?;
    let bob_sk =
        hex_array::<32>("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb")?;
    let bob_pk =
        hex_array::<32>("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f")?;
    let expected_ss =
        hex_array::<32>("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742")?;
    let reject_seed = [0xA7u8; 32];

    // All 12 canonical & high-bit-set RFC 7748 / Wycheproof low-order X25519 points:
    // u in {0, 1, 3256062509...3504 (ord 8), 3938235723...5823 (ord 8), p-1, p, p+1}
    // plus high-bit-255-set mirrors (u | 2^255).
    let low_order_hexes: [&str; 12] = [
        "0000000000000000000000000000000000000000000000000000000000000000", // 0 (order 2)
        "0100000000000000000000000000000000000000000000000000000000000000", // 1 (order 4)
        "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800", // order 8 (a)
        "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157", // order 8 (b)
        "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f", // p - 1 (twist order 4)
        "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f", // p (non-canonical 0)
        "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f", // p + 1 (non-canonical 1)
        "0000000000000000000000000000000000000000000000000000000000000080", // 2^255 + 0
        "0100000000000000000000000000000000000000000000000000000000000080", // 2^255 + 1
        "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b880", // 2^255 + order 8 (a)
        "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f11d7", // 2^255 + order 8 (b)
        "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff", // 2^255 + (p - 1)
    ];

    for hex_pt in low_order_hexes {
        let pt = hex_array::<32>(hex_pt)?;

        // X-Wing Draft-11 §5.5 raw_dh semantics: low-order point MUST yield exact all-zero [0; 32]
        assert_eq!(X25519DhKem::raw_dh(&alice_sk, &pt), [0u8; 32]);

        // DH-KEM encapsulate_deterministic MUST fail closed on low-order public keys
        assert_eq!(
            X25519DhKem::encapsulate_deterministic(&pt, &bob_sk),
            Err(CtaiError::InvalidKeyLength)
        );

        // DH-KEM decapsulate MUST trigger exact constant-time KMAC256 implicit rejection
        let mut expected_rej = [0u8; 32];
        expected_dh_implicit_reject(AlgId::X25519, &reject_seed, &pt, &mut expected_rej)?;
        let actual_rej = X25519DhKem::decapsulate(&alice_sk, &reject_seed, &pt);
        assert_ne!(actual_rej, [0u8; 32]);
        assert_eq!(actual_rej, expected_rej);
    }

    // RFC 7748 §5 high-bit-255 masking: setting bit 255 in peer u MUST match canonical u
    let mut bob_pk_high_bit = bob_pk;
    if let Some(last) = bob_pk_high_bit.last_mut() {
        *last |= 0x80;
    }
    assert_ne!(bob_pk_high_bit, bob_pk);
    assert_eq!(X25519DhKem::raw_dh(&alice_sk, &bob_pk), expected_ss);
    assert_eq!(
        X25519DhKem::raw_dh(&alice_sk, &bob_pk_high_bit),
        expected_ss
    );
    assert_eq!(
        X25519DhKem::decapsulate(&alice_sk, &reject_seed, &bob_pk_high_bit),
        expected_ss
    );

    // RFC 7748 §5.2 iterated X25519 test vector (k=9, u=9 -> 1 iteration & 1000 iterations)
    let mut k = [0u8; 32];
    let mut u = [0u8; 32];
    if let Some(first) = k.first_mut() {
        *first = 9;
    }
    if let Some(first) = u.first_mut() {
        *first = 9;
    }
    let iter1_expected =
        hex_array::<32>("422c8e7a6227d7bca1350b3e2bb7279f7897b87bb6854b783c60e80311ae3079")?;
    let iter1000_expected =
        hex_array::<32>("684cf59ba83309552800ef566f2f4d3c1c3887c49360e3875f2eb94d99532c51")?;

    for i in 1usize..=1000 {
        let next = X25519DhKem::raw_dh(&k, &u);
        u = k;
        k = next;
        if i == 1 {
            assert_eq!(k, iter1_expected);
        }
    }
    assert_eq!(k, iter1000_expected);

    Ok(())
}

#[test]
fn cat4_wycheproof_x448_low_order_points_and_non_canonical_reduction() -> Result<(), CtaiError> {
    let alice_sk = hex_array::<56>(
        "9a8f4925d1519f5775cf46b04b5800d4ee9ee8bae8bc5565d498c28d\
         d9c9baf574a9419744897391006382a6f127ab1d9ac2d8c0a598726b",
    )?;
    let bob_sk = hex_array::<56>(
        "1c306a7ac2a0e2e0990b294470cba339e6453772b075811d8fad0d1d\
         6927c120bb5ee8972b0d3e21374c9c921b09d1b0366f10b65173992d",
    )?;
    let reject_seed = [0xC9u8; 32];

    // All canonical & non-canonical RFC 7748 / Wycheproof Curve448 low-order points:
    // p = 2^448 - 2^224 - 1; low-order u in {0, 1, p-1, p, p+1}.
    let low_order_hexes: [&str; 5] = [
        // 0 (order 2)
        "00000000000000000000000000000000000000000000000000000000\
         00000000000000000000000000000000000000000000000000000000",
        // 1 (order 4 on Curve448)
        "01000000000000000000000000000000000000000000000000000000\
         00000000000000000000000000000000000000000000000000000000",
        // p - 1 = 2^448 - 2^224 - 2 (order 4 on quadratic twist)
        "feffffffffffffffffffffffffffffffffffffffffffffffffffffff\
         feffffffffffffffffffffffffffffffffffffffffffffffffffffff",
        // p = 2^448 - 2^224 - 1 (non-canonical 0 mod p)
        "ffffffffffffffffffffffffffffffffffffffffffffffffffffffff\
         feffffffffffffffffffffffffffffffffffffffffffffffffffffff",
        // p + 1 = 2^448 - 2^224 (non-canonical 1 mod p)
        "00000000000000000000000000000000000000000000000000000000\
         ffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
    ];

    for hex_pt in low_order_hexes {
        let pt = hex_array::<56>(hex_pt)?;
        assert_eq!(
            X448DhKem::encapsulate_deterministic(&pt, &bob_sk),
            Err(CtaiError::InvalidKeyLength)
        );
        let mut expected_rej = [0u8; 56];
        expected_dh_implicit_reject(AlgId::X448, &reject_seed, &pt, &mut expected_rej)?;
        let actual_rej = X448DhKem::decapsulate(&alice_sk, &reject_seed, &pt);
        assert_ne!(actual_rej, [0u8; 56]);
        assert_eq!(actual_rej, expected_rej);
    }

    // Wycheproof non-canonical high-value point: all-0xFF = 2^448 - 1 = 2^224 (mod p).
    // Must reduce cleanly mod p without panic and agree bit-for-bit with canonical u = 2^224.
    let all_ff = [0xFFu8; 56];
    let mut u_2_pow_224 = [0u8; 56];
    if let Some(b) = u_2_pow_224.get_mut(28) {
        *b = 0x01;
    }
    let ss_ff = X448DhKem::decapsulate(&alice_sk, &reject_seed, &all_ff);
    let ss_canon = X448DhKem::decapsulate(&alice_sk, &reject_seed, &u_2_pow_224);
    assert_ne!(ss_ff, [0u8; 56]);
    assert_eq!(ss_ff, ss_canon);

    Ok(())
}

#[test]
fn cat4_wycheproof_ed25519_scalar_malleability_torsion_points_and_nul_traps()
-> Result<(), CtaiError> {
    // Official RFC 8032 §7.1 Test 1 (empty), Test 2 (1 byte 0x72), Test 3 (2 bytes 0xaf82)
    let sk1 = hex_array::<ED25519_SEED_BYTES>(
        "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
    )?;
    let vk1 = hex_array::<ED25519_VK_BYTES>(
        "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
    )?;
    let sig1_expected = hex_array::<ED25519_SIG_BYTES>(
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155\
         5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
    )?;
    assert_eq!(Ed25519Sig::verifying_key_from_seed(&sk1), vk1);
    let sig1 = Ed25519Sig::sign(&sk1, b"")?;
    assert_eq!(sig1, sig1_expected);
    Ed25519Sig::verify(&vk1, b"", &sig1)?;

    // RFC 8032 §7.1 Test 2 (msg = [0x72])
    let sk2 = hex_array::<ED25519_SEED_BYTES>(
        "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
    )?;
    let vk2 = hex_array::<ED25519_VK_BYTES>(
        "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
    )?;
    let sig2_expected = hex_array::<ED25519_SIG_BYTES>(
        "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da\
         085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
    )?;
    assert_eq!(Ed25519Sig::verifying_key_from_seed(&sk2), vk2);
    assert_eq!(Ed25519Sig::sign(&sk2, &[0x72])?, sig2_expected);
    Ed25519Sig::verify(&vk2, &[0x72], &sig2_expected)?;

    // 1. Wycheproof scalar malleability: S' = S + L (valid mod L, non-canonical S' >= L)
    //    Group order L = 2^252 + 27742317777372353535851937790883648493 (little-endian)
    let order_l =
        hex_array::<32>("edd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010")?;
    let (r_part, s_part) = sig1.split_at(32);
    let s_arr: [u8; 32] = s_part.try_into().map_err(|_| CtaiError::InvalidKeyLength)?;
    let (s_plus_l, carry) = add_le_256(&s_arr, &order_l);
    assert!(!carry, "RFC 8032 Test 1 S + L must not overflow 256 bits");

    let mut malleable_sig = [0u8; ED25519_SIG_BYTES];
    let (m_r, m_s) = malleable_sig.split_at_mut(32);
    m_r.copy_from_slice(r_part);
    m_s.copy_from_slice(&s_plus_l);
    assert_eq!(
        Ed25519Sig::verify(&vk1, b"", &malleable_sig),
        Err(CtaiError::AuthenticationFailed)
    );

    // Exact boundary S == L and S == 2^256 - 1 MUST be rejected
    for bad_s in [order_l, [0xFFu8; 32]] {
        let mut sig_bad_s = sig1;
        if let Some(s_slot) = sig_bad_s.get_mut(32..) {
            s_slot.copy_from_slice(&bad_s);
        }
        assert_eq!(
            Ed25519Sig::verify(&vk1, b"", &sig_bad_s),
            Err(CtaiError::AuthenticationFailed)
        );
    }

    // 2. All 8 canonical Edwards25519 small-order torsion points (orders 1, 2, 4, 4, 8, 8, 8, 8)
    let torsion_points_hex: [&str; 8] = [
        "0100000000000000000000000000000000000000000000000000000000000000", // order 1 (identity)
        "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f", // order 2
        "0000000000000000000000000000000000000000000000000000000000000000", // order 4 (+)
        "0000000000000000000000000000000000000000000000000000000000000080", // order 4 (-)
        "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05", // order 8
        "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85", // order 8
        "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a", // order 8
        "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa", // order 8
    ];

    for tp_hex in torsion_points_hex {
        let tp = hex_array::<32>(tp_hex)?;

        // Small-order R with valid vk -> rejected
        let mut bad_r_sig = sig1;
        if let Some(r_slot) = bad_r_sig.get_mut(..32) {
            r_slot.copy_from_slice(&tp);
        }
        assert_eq!(
            Ed25519Sig::verify(&vk1, b"", &bad_r_sig),
            Err(CtaiError::AuthenticationFailed)
        );

        // Classic cofactor-bypass forgery: vk = torsion point, R = torsion point, S = 0.
        // Non-strict cofactored verifiers (8*S*B == 8*R + 8*k*A) accept this; CTQC MUST reject!
        let mut zero_s_sig = [0u8; ED25519_SIG_BYTES];
        if let Some(r_slot) = zero_s_sig.get_mut(..32) {
            r_slot.copy_from_slice(&tp);
        }
        assert_eq!(
            Ed25519Sig::verify(&tp, b"cofactor-bypass-attempt", &zero_s_sig),
            Err(CtaiError::AuthenticationFailed)
        );
    }

    // 3. Non-canonical public keys (y >= p = 2^255 - 19) MUST be rejected
    for non_canon_vk_hex in [
        "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f", // y = p
        "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f", // y = p + 1
        "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f", // y = 2^255 - 1
    ] {
        let non_canon_vk = hex_array::<32>(non_canon_vk_hex)?;
        assert_eq!(
            Ed25519Sig::verify(&non_canon_vk, b"", &sig1),
            Err(CtaiError::AuthenticationFailed)
        );
    }

    // 4. NUL-byte 0x00 embedded messages
    let sig_nul_a = Ed25519Sig::sign(&sk1, b"ed25519\x00a")?;
    Ed25519Sig::verify(&vk1, b"ed25519\x00a", &sig_nul_a)?;
    for wrong_msg in [b"ed25519\x00b".as_slice(), b"ed25519\x00", b"ed25519", b""] {
        assert_eq!(
            Ed25519Sig::verify(&vk1, wrong_msg, &sig_nul_a),
            Err(CtaiError::AuthenticationFailed)
        );
    }

    Ok(())
}

// =============================================================================
// Category 5 — ISO/IEC 18033-2:2006/Amd 2:2026 FrodoKEM-1344-SHAKE,
// IETF X-Wing Draft-11, & Composite Combiner Cross-Spec Traps
// =============================================================================

#[test]
fn cat5_iso18033_frodokem1344_official_kat_botan_vector_and_multi_offset_tamper()
-> Result<(), CtaiError> {
    // 1. Official Microsoft PQCrypto-LWEKE / ISO/IEC 18033-2 Amd 2 FrodoKEM-1344-SHAKE COUNT=0
    //    (PQCkemKAT_43088_shake.rsp, expanded from NIST AES-256-CTR DRBG seed 06155023...FFA1).
    let kat_seed = hex_array::<FRODO1344_SEED_BYTES>(
        "7c9935a0b07694aa0c6d10e4db6b1add2fd81a25ccb148032dcd739936737f2d\
         b505d7cfad1b497499323c8686325e4792f267aafa3f87ca60d01cb54f29202a\
         3e784ccb7ebcdcfd45542b7f6af778742e0f4479175084aa488b3b74340678aa\
         38e22e9628b0a161fdeb0bd252173b9c",
    )?;
    let kat_mu = hex_array::<FRODO1344_MU_BYTES>(
        "9f08587687ff66765c671de73e918d2823ca573ff4e7a31a9160324026e540ea",
    )?;
    let kat_salt = hex_array::<FRODO1344_SALT_BYTES>(
        "cb3a04e0d54c75deb9705bfdfbdf935a7528802ee6e5b0c6a73b2b761d9bd084\
         8a6e4cf3fc4ca84f14e0331af35bfef41e42b13a6dae6df937f738c1857ba1ca",
    )?;
    const KAT_PK_SHA3_512: &str = "b90cff6ab8fcd006e71f6e51aa73efc0175a47c92d2562acc7c3c9d8c59fc430bfcbb6b607cba815a8c1a5e65f405b242f54f3cd11943057df898753abe6f7a2";
    const KAT_CT_SHA3_512: &str = "eed2b78e6136ee8e9810ac799f814aefa1b6869ea412baa0c749dbdf596b027bbf7ee249fb3fcdc86121e59c5fc14bc906d42256959ecb66e7afbfbd4fe71f23";
    const KAT_SS_HEX: &str = "8d20f971464df19e0561bdd385afd0e2ef0ce212efd45a632f5d2c64f3d66aac";

    let kat_pk = FrodoKem1344Shake::public_key_from_seed(&kat_seed);
    assert_eq!(kat_pk.len(), FRODO1344_PK_BYTES);
    assert_eq!(sha3_512_hex(&kat_pk), KAT_PK_SHA3_512);
    let (kat_ct, kat_ss) =
        FrodoKem1344Shake::encapsulate_deterministic(&kat_pk, &kat_mu, &kat_salt)?;
    assert_eq!(kat_ct.len(), FRODO1344_CT_BYTES);
    assert_eq!(sha3_512_hex(&kat_ct), KAT_CT_SHA3_512);
    assert_eq!(to_hex(&kat_ss), KAT_SS_HEX);
    assert_eq!(
        FrodoKem1344Shake::decapsulate_from_seed(&kat_seed, &kat_ct)?,
        kat_ss
    );

    // 2. Independent Botan 3.12.0 FrodoKEM-1344-SHAKE cross-lineage vector
    //    (seed=[0x2A;112], mu=[0x3B;32], salt=[0x4C;64]).
    const BOTAN_PK_SHA3_512: &str = "bb33d74f035a28ba6054b728246811a0c53f516549fa0ce7f2a449616a84ad8537c0e561a13d6cf4ad6440eb596b25fdbd789c02970c46f64dc4b060d26ff3ba";
    const BOTAN_CT_SHA3_512: &str = "5aa335e8d7212b0e0f7da4945380225b3d8039dce4e48e6c5acef166d0e55ea01cb0ce55a3427a0dd06fc055b4bb5b03008c8105be9ce4e6726678d6385cace6";
    const BOTAN_SS_HEX: &str = "8a84c610d205b10002acd16278ed3bae5cb3b9b0cda7f1c982947dc6852c2f0b";

    let b_seed = [0x2Au8; FRODO1344_SEED_BYTES];
    let b_mu = [0x3Bu8; FRODO1344_MU_BYTES];
    let b_salt = [0x4Cu8; FRODO1344_SALT_BYTES];

    let b_pk = FrodoKem1344Shake::public_key_from_seed(&b_seed);
    assert_eq!(sha3_512_hex(&b_pk), BOTAN_PK_SHA3_512);
    let (b_ct, b_ss) = FrodoKem1344Shake::encapsulate_deterministic(&b_pk, &b_mu, &b_salt)?;
    assert_eq!(sha3_512_hex(&b_ct), BOTAN_CT_SHA3_512);
    assert_eq!(to_hex(&b_ss), BOTAN_SS_HEX);

    // 3. Multi-offset ciphertext tamper across c1 (0..21504), c2 (21504..21632), and salt (21632..21696):
    //    MUST match exact ISO/IEC 18033-2 Amd 2 implicit rejection SHAKE256(tampered_ct || s, 32)
    //    across all decapsulation engines (expanded, serial, cached Matrix A).
    let exp = Frodo1344ExpandedKey::from_seed(&b_seed);
    let exp_cached = Frodo1344ExpandedKey::from_seed(&b_seed).with_cached_matrix_a();
    let (s_secret, _) = b_seed.split_at(32);

    for offset in [0usize, 10_752, 21_503, 21_504, 21_631, 21_632, 21_695] {
        let mut tampered = b_ct.clone();
        let slot = tampered.get_mut(offset).ok_or(CtaiError::MalformedHeader)?;
        *slot ^= 0x01;

        let mut expected_rej = [0u8; 32];
        let mut xof = Shake256Hasher::new();
        xof.update(&tampered);
        xof.update(s_secret);
        xof.finalize_xof(&mut expected_rej);

        let rej_exp = exp.decapsulate(&tampered)?;
        let rej_ser = exp.decapsulate_serial(&tampered)?;
        let rej_cached = exp_cached.decapsulate(&tampered)?;
        assert_ne!(rej_exp, b_ss);
        assert_ne!(rej_exp, [0u8; 32]);
        assert_eq!(rej_exp, expected_rej);
        assert_eq!(rej_ser, expected_rej);
        assert_eq!(rej_cached, expected_rej);
    }

    // Wrong pk/ct lengths rejected cleanly
    assert_eq!(
        FrodoKem1344Shake::encapsulate_deterministic(&[0u8; 32], &b_mu, &b_salt),
        Err(CtaiError::InvalidKeyLength)
    );
    assert_eq!(
        exp.decapsulate(&[0u8; 32]),
        Err(CtaiError::InvalidKeyLength)
    );

    Ok(())
}

#[test]
fn cat5_xwing_draft11_and_composite_sig_nul_context_and_cross_domain_traps() -> Result<(), CtaiError>
{
    // 1. Official IETF `draft-connolly-cfrg-xwing-kem-11` Appendix C Vector 1
    let xw_seed =
        hex_array::<32>("7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef26")?;
    let xw_eseed = hex_array::<64>(
        "3cb1eea988004b93103cfb0aeefd2a686e01fa4a58e8a3639ca8a1e3f9ae57e2\
         35b8cc873c23dc62b8d260169afa2f75ab916a58d974918835d25e6a435085b2",
    )?;
    let xw_ss_expected =
        hex_array::<32>("d2df0522128f09dd8e2c92b1e905c793d8f57a54c3da25861f10bf4ca613e384")?;

    let xw_pk = XWingKem::public_key_from_seed(&xw_seed);
    let (xw_ct, xw_ss) = XWingKem::encapsulate_deterministic(&xw_pk, &xw_eseed)?;
    assert_eq!(xw_ss, xw_ss_expected);
    assert_eq!(XWingKem::decapsulate(&xw_seed, &xw_ct)?, xw_ss_expected);

    // Non-reduced ML-KEM-768 coeff = 3329 inside X-Wing pk_M rejected
    let mut bad_xw_pk = xw_pk;
    set_mlkem_coeff_12(&mut bad_xw_pk, 767, 3329)?;
    assert_eq!(
        XWingKem::encapsulate_deterministic(&bad_xw_pk, &xw_eseed),
        Err(CtaiError::InvalidKeyLength)
    );

    // 2. Composite signature cross-spec traps on BOTH `0x0102` (CTAI-SIG-COMB-v1: ML-DSA-87 + SLH-DSA-256f)
    //    AND `0x0201` (RFC 10073: ML-DSA-65 + Ed25519)
    fn check_composite_sig_traps<S: CompositeSigSuite>(seed_byte: u8) -> Result<(), CtaiError> {
        let mut rng = CtaiDrbg::new_from_entropy(DeterministicEntropy(seed_byte))?;
        let sk = SigningSeed::<S>::from_seed([seed_byte; 64], 3);
        let vk = sig_keygen_from_seed(&sk)?;

        let msg_a = b"payload\x00part_a";
        let msg_b = b"payload\x00part_b";
        let ctx_a = b"tenant\x00a";
        let ctx_b = b"tenant\x00b";

        // NUL-truncated context & message confusion MUST fail closed
        let sig_env = sign_message(
            &sk,
            &vk,
            SigDomain::EnvelopeAttached,
            ctx_a,
            msg_a,
            &mut rng,
        )?;
        verify_message(&vk, SigDomain::EnvelopeAttached, ctx_a, msg_a, &sig_env)?;

        for bad_ctx in [ctx_b.as_slice(), b"tenant\x00", b"tenant", b"\x00", b""] {
            assert_eq!(
                verify_message(&vk, SigDomain::EnvelopeAttached, bad_ctx, msg_a, &sig_env),
                Err(CtaiError::AuthenticationFailed)
            );
        }
        for bad_msg in [msg_b.as_slice(), b"payload\x00", b"payload", b""] {
            assert_eq!(
                verify_message(&vk, SigDomain::EnvelopeAttached, ctx_a, bad_msg, &sig_env),
                Err(CtaiError::AuthenticationFailed)
            );
        }

        // Cross-domain replay across all other SigDomain variants MUST fail closed
        for other_domain in [
            SigDomain::SignedContainer,
            SigDomain::RawDetached,
            SigDomain::MerkleBatch,
        ] {
            assert_eq!(
                verify_message(&vk, other_domain, ctx_a, msg_a, &sig_env),
                Err(CtaiError::AuthenticationFailed)
            );
        }

        // Reverse direction: SignedContainer MUST NOT replay as EnvelopeAttached
        let sig_cont = sign_message(&sk, &vk, SigDomain::SignedContainer, ctx_a, msg_a, &mut rng)?;
        verify_message(&vk, SigDomain::SignedContainer, ctx_a, msg_a, &sig_cont)?;
        assert_eq!(
            verify_message(&vk, SigDomain::EnvelopeAttached, ctx_a, msg_a, &sig_cont),
            Err(CtaiError::AuthenticationFailed)
        );

        // Composite context boundary: MAX_SIG_CONTEXT_BYTES (220) accepted, 221 rejected
        let ctx_max = [0x00u8; MAX_SIG_CONTEXT_BYTES];
        let ctx_over = [0x00u8; MAX_SIG_CONTEXT_BYTES + 1];
        let sig_max = sign_message(&sk, &vk, SigDomain::RawDetached, &ctx_max, msg_a, &mut rng)?;
        verify_message(&vk, SigDomain::RawDetached, &ctx_max, msg_a, &sig_max)?;
        assert_eq!(
            sign_message(&sk, &vk, SigDomain::RawDetached, &ctx_over, msg_a, &mut rng),
            Err(CtaiError::InvalidKeyLength)
        );
        assert_eq!(
            verify_message(&vk, SigDomain::RawDetached, &ctx_over, msg_a, &sig_max),
            Err(CtaiError::AuthenticationFailed)
        );

        Ok(())
    }

    check_composite_sig_traps::<CtaiSovereignMaxFrodo>(0x41)?;
    check_composite_sig_traps::<CtaiInteropXWing>(0x42)?;

    // 3. Raw RFC 10073 (`id-MLDSA65-Ed25519-SHA512`) NUL-context & exact 255/256 boundary
    let m_seed = [0x21u8; MLDSA_SEED_BYTES];
    let e_seed = [0x22u8; ED25519_SEED_BYTES];
    let m_rand = [0x23u8; MLDSA_SIGN_RAND_BYTES];
    let rfc_pk = Rfc10073MlDsa65Ed25519::public_key_from_seeds(&m_seed, &e_seed);

    let rfc_sig_nul = Rfc10073MlDsa65Ed25519::sign_deterministic(
        &m_seed,
        &e_seed,
        b"rfc10073\x00msg",
        b"tenant\x00a",
        &m_rand,
    )?;
    Rfc10073MlDsa65Ed25519::verify(&rfc_pk, b"rfc10073\x00msg", b"tenant\x00a", &rfc_sig_nul)?;
    assert_eq!(
        Rfc10073MlDsa65Ed25519::verify(&rfc_pk, b"rfc10073\x00msg", b"tenant\x00b", &rfc_sig_nul),
        Err(CtaiError::AuthenticationFailed)
    );
    assert_eq!(
        Rfc10073MlDsa65Ed25519::verify(&rfc_pk, b"rfc10073\x00msg", b"tenant", &rfc_sig_nul),
        Err(CtaiError::AuthenticationFailed)
    );

    let ctx_255 = [0x00u8; 255];
    let ctx_256 = [0x00u8; 256];
    let rfc_sig_255 =
        Rfc10073MlDsa65Ed25519::sign_deterministic(&m_seed, &e_seed, b"m", &ctx_255, &m_rand)?;
    Rfc10073MlDsa65Ed25519::verify(&rfc_pk, b"m", &ctx_255, &rfc_sig_255)?;
    assert_eq!(
        Rfc10073MlDsa65Ed25519::sign_deterministic(&m_seed, &e_seed, b"m", &ctx_256, &m_rand),
        Err(CtaiError::InvalidKeyLength)
    );
    assert_eq!(
        Rfc10073MlDsa65Ed25519::verify(&rfc_pk, b"m", &ctx_256, &rfc_sig_255),
        Err(CtaiError::AuthenticationFailed)
    );

    Ok(())
}

// =============================================================================
// Category 6 — Symmetric AEAD Wycheproof Boundary, Nonce/Tag, & CMT-4 Traps
// =============================================================================

#[test]
fn cat6_aead_official_spec_kats_and_wycheproof_boundary_traps() -> Result<(), CtaiError> {
    // 1. Official RFC 8452 AES-256-GCM-SIV Appendix C.2 empty-PT + empty-AAD & non-empty vectors
    let mut k_siv = [0u8; 32];
    if let Some(first) = k_siv.first_mut() {
        *first = 0x01;
    }
    let mut n_siv = [0u8; 12];
    if let Some(first) = n_siv.first_mut() {
        *first = 0x03;
    }
    let (siv_ct, siv_tag) =
        aes_gcm_siv_seal_detached(&k_siv, &n_siv, &[0x01], &hex_to_vec("0200000000000000")?)?;
    assert_eq!(siv_ct, hex_to_vec("1de22967237a8132")?);
    assert_eq!(
        siv_tag,
        hex_array::<16>("91213f267e3b452f02d01ae33e4ec854")?
    );
    assert_eq!(
        aes_gcm_siv_open_detached(&k_siv, &n_siv, &[0x01], &siv_ct, &siv_tag)?.as_slice(),
        hex_to_vec("0200000000000000")?.as_slice()
    );

    // 2. Official NIST SP 800-38D AES-256-GCM Test Case 13 (empty PT & AAD)
    let (gcm_ct, gcm_tag) = seal_aes256_gcm_detached(&[0u8; 32], &[0u8; 12], &[], &[])?;
    assert!(gcm_ct.is_empty());
    assert_eq!(
        gcm_tag,
        hex_array::<16>("530f8afbc74536b9a963b4f1c4cb738b")?
    );
    assert!(open_aes256_gcm_detached(&[0u8; 32], &[0u8; 12], &[], &gcm_ct, &gcm_tag)?.is_empty());

    // 3. Official draft-irtf-cfrg-xchacha XChaCha20-Poly1305 Appendix A.1
    let xcp_k =
        hex_array::<32>("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f")?;
    let xcp_n = hex_array::<24>("404142434445464748494a4b4c4d4e4f5051525354555657")?;
    let xcp_aad = hex_to_vec("50515253c0c1c2c3c4c5c6c7")?;
    let xcp_pt = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
    let (xcp_ct, xcp_tag) = xchacha20poly1305_seal_detached(&xcp_k, &xcp_n, &xcp_aad, xcp_pt)?;
    assert_eq!(
        xcp_tag,
        hex_array::<16>("c0875924c1c7987947deafd8780acf49")?
    );
    assert_eq!(
        xchacha20poly1305_open_detached(&xcp_k, &xcp_n, &xcp_aad, &xcp_ct, &xcp_tag)?.as_slice(),
        xcp_pt.as_slice()
    );

    // 4. Official IRTF RFC 10032 AEGIS-256 Appendix A.3.3 (empty PT & AAD)
    let aeg_k =
        hex_array::<32>("1001000000000000000000000000000000000000000000000000000000000000")?;
    let aeg_n =
        hex_array::<32>("1000020000000000000000000000000000000000000000000000000000000000")?;
    let mut aeg_empty: [u8; 0] = [];
    let (aeg_t128, aeg_t256) = raw_aegis256_encrypt_in_place(&aeg_k, &aeg_n, &[], &mut aeg_empty)?;
    assert_eq!(
        aeg_t128,
        hex_array::<16>("e3def978a0f054afd1e761d7553afba3")?
    );
    assert_eq!(
        aeg_t256,
        hex_array::<32>("6a348c930adbd654896e1666aad67de989ea75ebaa2b82fb588977b1ffec864a")?
    );
    raw_aegis256_decrypt_in_place_256(&aeg_k, &aeg_n, &[], &mut aeg_empty, &aeg_t256)?;

    // 5. Raw XChaCha20-SIV empty-plaintext tamper & AAD trap
    let (xsiv_ct, xsiv_tag) = xchacha20_siv_seal_detached(
        ctai_primitives::SuiteId::CtaiSovereignMaxFrodo,
        &xcp_k,
        &xcp_n,
        b"aad\x00a",
        b"",
    )?;
    assert!(xsiv_ct.is_empty());
    assert!(
        xchacha20_siv_open_detached(
            ctai_primitives::SuiteId::CtaiSovereignMaxFrodo,
            &xcp_k,
            &xcp_n,
            b"aad\x00a",
            &xsiv_ct,
            &xsiv_tag,
        )?
        .is_empty()
    );
    assert_eq!(
        xchacha20_siv_open_detached(
            ctai_primitives::SuiteId::CtaiSovereignMaxFrodo,
            &xcp_k,
            &xcp_n,
            b"aad\x00b",
            &xsiv_ct,
            &xsiv_tag,
        ),
        Err(CtaiError::AuthenticationFailed)
    );

    // 6. Comprehensive Wycheproof boundary & CMT-4 traps across all suites:
    //    0x0101 (AES-256-GCM-SIV), 0x0102 (XChaCha20-SIV), 0x0103 (XChaCha20-Poly1305),
    //    0x0112 (Turbo MRAE), 0x0113 (Turbo SW MRAE), 0x0114 (AEGIS-256 + CTX-384),
    //    0x0201 (X-Wing AES-256-GCM-SIV), 0x0301 (CNSA-2.0 AES-256-GCM).
    fn check_wycheproof_suite<S: Suite>() -> Result<(), CtaiError> {
        let k1 = [0x6Au8; 32];
        let mut k2 = k1;
        if let Some(first) = k2.first_mut() {
            *first ^= 0x01;
        }
        let nonce = vec![0x3Cu8; S::AEAD_NONCE_BYTES];
        let aad = b"wycheproof\x00aad-a";
        let aad_nul_b = b"wycheproof\x00aad-b";
        let session = AeadSession::<S>::new(&k1)?;

        // A. Empty-plaintext tampered tags (first, middle, last byte flip + all-zero + all-0xFF)
        let (empty_ct, empty_tag) = seal_detached::<S>(&k1, &nonce, aad, b"")?;
        assert!(empty_ct.is_empty());
        assert_eq!(empty_tag.len(), S::WIRE_TAG_BYTES);
        assert!(open_detached::<S>(&k1, &nonce, aad, &empty_ct, &empty_tag)?.is_empty());

        for idx in [0usize, S::WIRE_TAG_BYTES / 2, S::WIRE_TAG_BYTES - 1] {
            let mut bad_tag = empty_tag.clone();
            if let Some(b) = bad_tag.get_mut(idx) {
                *b ^= 0x01;
            }
            assert_eq!(
                open_detached::<S>(&k1, &nonce, aad, &empty_ct, &bad_tag),
                Err(CtaiError::AuthenticationFailed)
            );
        }
        for bogus_byte in [0x00u8, 0xFF] {
            let bogus_tag = vec![bogus_byte; S::WIRE_TAG_BYTES];
            if bogus_tag != empty_tag {
                assert_eq!(
                    open_detached::<S>(&k1, &nonce, aad, &empty_ct, &bogus_tag),
                    Err(CtaiError::AuthenticationFailed)
                );
            }
        }

        // B. 1-bit AAD flip & NUL-byte AAD confusion
        let mut aad_1bit = aad.to_vec();
        if let Some(last) = aad_1bit.last_mut() {
            *last ^= 0x01;
        }
        for bad_aad in [
            aad_1bit.as_slice(),
            aad_nul_b.as_slice(),
            b"wycheproof",
            b"",
            b"\x00",
        ] {
            assert_eq!(
                open_detached::<S>(&k1, &nonce, bad_aad, &empty_ct, &empty_tag),
                Err(CtaiError::AuthenticationFailed)
            );
        }

        // C. Truncated & extended tags
        for bad_len in [
            0usize,
            1,
            15,
            16,
            S::WIRE_TAG_BYTES.saturating_sub(1),
            S::WIRE_TAG_BYTES + 1,
        ] {
            if bad_len == S::WIRE_TAG_BYTES {
                continue;
            }
            let resized: Vec<u8> = if bad_len < S::WIRE_TAG_BYTES {
                empty_tag.get(..bad_len).unwrap_or(&[]).to_vec()
            } else {
                let mut v = empty_tag.clone();
                v.resize(bad_len, 0x00);
                v
            };
            assert_eq!(
                open_detached::<S>(&k1, &nonce, aad, &empty_ct, &resized),
                Err(CtaiError::AuthenticationFailed)
            );
        }

        // D. Invalid nonce lengths & 1-bit nonce flip
        for bad_nlen in [0usize, 1, 11, 13, 16, 23, 25, 31, 33] {
            if bad_nlen == S::AEAD_NONCE_BYTES {
                continue;
            }
            let bad_n = vec![0x3Cu8; bad_nlen];
            assert_eq!(
                seal_detached::<S>(&k1, &bad_n, aad, b"x"),
                Err(CtaiError::InvalidKeyLength)
            );
            assert_eq!(
                open_detached::<S>(&k1, &bad_n, aad, &empty_ct, &empty_tag),
                Err(CtaiError::InvalidKeyLength)
            );
        }
        let mut flipped_nonce = nonce.clone();
        if let Some(b) = flipped_nonce.last_mut() {
            *b ^= 0x01;
        }
        assert_eq!(
            open_detached::<S>(&k1, &flipped_nonce, aad, &empty_ct, &empty_tag),
            Err(CtaiError::AuthenticationFailed)
        );

        // E. Non-block-aligned payload lengths, CMT-4 key commitment, and zeroize-on-error in-place
        for len in [1usize, 15, 16, 17, 31, 32, 33, 63, 64, 65] {
            let pt: Vec<u8> = (0..len).map(|i| (i as u8).wrapping_mul(29)).collect();
            let (ct, tag) = seal_detached::<S>(&k1, &nonce, aad, &pt)?;
            assert_eq!(
                open_detached::<S>(&k1, &nonce, aad, &ct, &tag)?.as_slice(),
                pt.as_slice()
            );

            // Different key MUST fail closed (CMT-4 key commitment)
            assert_eq!(
                open_detached::<S>(&k2, &nonce, aad, &ct, &tag),
                Err(CtaiError::AuthenticationFailed)
            );

            // In-place failure MUST zeroize the entire buffer
            let mut fail_buf = ct.clone();
            let mut bad_tag = tag.clone();
            if let Some(b) = bad_tag.last_mut() {
                *b ^= 0x80;
            }
            assert_eq!(
                session.open_in_place_detached(&nonce, aad, &mut fail_buf, &bad_tag),
                Err(CtaiError::AuthenticationFailed)
            );
            assert!(fail_buf.iter().all(|&b| b == 0));
        }

        // F. For all committing suites (CMT4_BITS > 0), two distinct keys encrypting identical
        //    (N, A, M) MUST produce distinct commitment tags and never cross-open.
        if S::CMT4_BITS > 0 {
            let (ct_a, tag_a) = seal_detached::<S>(&k1, &nonce, aad, b"commit-check")?;
            let (ct_b, tag_b) = seal_detached::<S>(&k2, &nonce, aad, b"commit-check")?;
            assert_ne!(tag_a, tag_b);
            assert_eq!(
                open_detached::<S>(&k1, &nonce, aad, &ct_b, &tag_b),
                Err(CtaiError::AuthenticationFailed)
            );
            assert_eq!(
                open_detached::<S>(&k2, &nonce, aad, &ct_a, &tag_a),
                Err(CtaiError::AuthenticationFailed)
            );
        }

        Ok(())
    }

    check_wycheproof_suite::<CtaiSovereignMaxHqc>()?;
    check_wycheproof_suite::<CtaiSovereignMaxFrodo>()?;
    check_wycheproof_suite::<CtaiSovereignBalanced>()?;
    check_wycheproof_suite::<CtaiSovereignTurboMrae>()?;
    check_wycheproof_suite::<CtaiSovereignTurboSwMrae>()?;
    check_wycheproof_suite::<CtaiSovereignStreamAegis>()?;
    check_wycheproof_suite::<CtaiInteropXWing>()?;
    check_wycheproof_suite::<Cnsa2Strict>()?;

    // G. Cross-suite CMT-4 commitment separation between suites sharing identical nonce & tag geometry
    //    - 12 B nonce / 64 B wire tag: 0x0101, 0x0112, 0x0201
    //    - 24 B nonce / 72 B wire tag: 0x0102, 0x0113
    let k = [0x88u8; 32];
    let n12 = [0x12u8; 12];
    let (ct_0101, tag_0101) = seal_detached::<CtaiSovereignMaxHqc>(&k, &n12, b"aad", b"msg")?;
    assert_eq!(
        open_detached::<CtaiInteropXWing>(&k, &n12, b"aad", &ct_0101, &tag_0101),
        Err(CtaiError::AuthenticationFailed)
    );
    assert_eq!(
        open_detached::<CtaiSovereignTurboMrae>(&k, &n12, b"aad", &ct_0101, &tag_0101),
        Err(CtaiError::AuthenticationFailed)
    );
    let (ct_0201, tag_0201) = seal_detached::<CtaiInteropXWing>(&k, &n12, b"aad", b"msg")?;
    assert_eq!(
        open_detached::<CtaiSovereignMaxHqc>(&k, &n12, b"aad", &ct_0201, &tag_0201),
        Err(CtaiError::AuthenticationFailed)
    );

    let n24 = [0x24u8; 24];
    let (ct_0102, tag_0102) = seal_detached::<CtaiSovereignMaxFrodo>(&k, &n24, b"aad", b"msg")?;
    assert_eq!(
        open_detached::<CtaiSovereignTurboSwMrae>(&k, &n24, b"aad", &ct_0102, &tag_0102),
        Err(CtaiError::AuthenticationFailed)
    );
    let (ct_0113, tag_0113) = seal_detached::<CtaiSovereignTurboSwMrae>(&k, &n24, b"aad", b"msg")?;
    assert_eq!(
        open_detached::<CtaiSovereignMaxFrodo>(&k, &n24, b"aad", &ct_0113, &tag_0113),
        Err(CtaiError::AuthenticationFailed)
    );

    Ok(())
}
