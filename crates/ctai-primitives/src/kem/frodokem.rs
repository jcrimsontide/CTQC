//! ISO/IEC 18033-2 Amd 2 salted `FrodoKEM-1344-SHAKE` (`AlgId::FrodoKem1344Shake = 0x0021`).
//!
//! 100% constant-time, zero-`unsafe`, `#![no_std]` + `alloc` plain-LWE KEM over
//! $q = 2^{16}$, $n = 1344$, $\bar{m} = \bar{n} = 8$, $B = 4$, `len_salt = 64 B`,
//! `len_seedSE = 64 B`, backed by F*-verified `libcrux-sha3` (`SHAKE128` / `SHAKE256`).
//! Generates the $1344 \times 1344$ matrix $A$ row-by-row on the fly (`2,688 B` scratch)
//! so peak heap usage stays minimal even on constrained targets.

use alloc::vec;
use alloc::vec::Vec;
use subtle::{ConditionallySelectable, ConstantTimeEq};
use zeroize::{Zeroize, Zeroizing};

use crate::error::CtaiError;
use crate::hash::{Shake256Hasher, shake256};
use crate::hw_guard::DitGuard;

const N: usize = 1344;
const NBAR: usize = 8;
const MBAR: usize = 8;
const LEN_SEED_A: usize = 16;
const LEN_Z: usize = 16;
const LEN_S: usize = 32;
const LEN_SEED_SE: usize = 64;
const LEN_PKH: usize = 32;

/// `FrodoKEM-1344-SHAKE` keygen seed length (`s [32] || seedSE [64] || z [16] = 112 B`).
pub const FRODO1344_SEED_BYTES: usize = LEN_S + LEN_SEED_SE + LEN_Z;
/// `FrodoKEM-1344-SHAKE` encapsulation message randomness (`mu`, `32 B`).
pub const FRODO1344_MU_BYTES: usize = 32;
/// `FrodoKEM-1344-SHAKE` ISO/IEC 18033-2 Amd 2 salt length (`64 B`).
pub const FRODO1344_SALT_BYTES: usize = 64;
/// `FrodoKEM-1344-SHAKE` public key length (`16 + 1344*8*2 = 21,520 B`).
pub const FRODO1344_PK_BYTES: usize = LEN_SEED_A + N * NBAR * 2;
/// `FrodoKEM-1344-SHAKE` ciphertext length (`1344*8*2 + 8*8*2 + 64 = 21,696 B`).
pub const FRODO1344_CT_BYTES: usize = MBAR * N * 2 + MBAR * NBAR * 2 + FRODO1344_SALT_BYTES;
/// `FrodoKEM-1344-SHAKE` shared secret length (`32 B`).
pub const FRODO1344_SS_BYTES: usize = 32;

const C1_BYTES: usize = MBAR * N * 2;
const C2_BYTES: usize = MBAR * NBAR * 2;

/// Exact CDF table $T_\chi(0..6)$ for `Frodo-1344` ($\sigma = 1.4$, FrodoKEM Spec Table 3).
const CDF_TABLE_1344: [u16; 6] = [9142, 23462, 30338, 32361, 32725, 32765];

/// Sealed adapter for ISO/IEC 18033-2 Amd 2 salted `FrodoKEM-1344-SHAKE`.
pub struct FrodoKem1344Shake;

impl FrodoKem1344Shake {
    /// Deterministically derives the `21,520`-byte public key from `seed` (`s || seedSE || z`).
    pub fn public_key_from_seed(seed: &[u8; FRODO1344_SEED_BYTES]) -> Vec<u8> {
        let _dit = DitGuard::enter();
        let (pk, mut st) = keygen_internal(seed);
        st.zeroize();
        pk
    }

    /// Encapsulates deterministically under `pk_bytes` using `mu` (`32 B`) and `salt` (`64 B`).
    pub fn encapsulate_deterministic(
        pk_bytes: &[u8],
        mu: &[u8; FRODO1344_MU_BYTES],
        salt: &[u8; FRODO1344_SALT_BYTES],
    ) -> Result<(Vec<u8>, [u8; FRODO1344_SS_BYTES]), CtaiError> {
        let _dit = DitGuard::enter();
        if pk_bytes.len() != FRODO1344_PK_BYTES {
            return Err(CtaiError::InvalidKeyLength);
        }
        let (seed_a_slice, b_bytes) = pk_bytes.split_at(LEN_SEED_A);
        let seed_a: [u8; LEN_SEED_A] = seed_a_slice
            .try_into()
            .map_err(|_| CtaiError::InvalidKeyLength)?;

        let mut pkh = [0u8; LEN_PKH];
        shake256(pk_bytes, &mut pkh);

        let mut seed_se_k = [0u8; LEN_SEED_SE + FRODO1344_SS_BYTES];
        let mut h_g = Shake256Hasher::new();
        h_g.update(&pkh);
        h_g.update(mu);
        h_g.update(salt);
        h_g.finalize_xof(&mut seed_se_k);
        let (seed_se, k_slice) = seed_se_k.split_at(LEN_SEED_SE);

        let mut c1_c2 = encrypt_pke(&seed_a, b_bytes, seed_se, mu);

        let mut ct = Vec::with_capacity(FRODO1344_CT_BYTES);
        ct.extend_from_slice(&c1_c2);
        ct.extend_from_slice(salt);
        c1_c2.zeroize();

        let mut ss = [0u8; FRODO1344_SS_BYTES];
        let mut h_ss = Shake256Hasher::new();
        h_ss.update(&ct);
        h_ss.update(k_slice);
        h_ss.finalize_xof(&mut ss);

        seed_se_k.zeroize();
        Ok((ct, ss))
    }

    /// Seed-only `FrodoKEM-1344-SHAKE` decapsulation with constant-time FO implicit rejection.
    pub fn decapsulate_from_seed(
        seed: &[u8; FRODO1344_SEED_BYTES],
        ct_bytes: &[u8],
    ) -> Result<[u8; FRODO1344_SS_BYTES], CtaiError> {
        let _dit = DitGuard::enter();
        if ct_bytes.len() != FRODO1344_CT_BYTES {
            return Err(CtaiError::InvalidKeyLength);
        }
        let (s_slice, _) = seed.split_at(LEN_S);
        let (pk, st_raw) = keygen_internal(seed);
        let mut st = Zeroizing::new(st_raw);
        let (seed_a_slice, b_bytes) = pk.split_at(LEN_SEED_A);
        let seed_a: [u8; LEN_SEED_A] = seed_a_slice
            .try_into()
            .map_err(|_| CtaiError::InvalidKeyLength)?;

        let mut pkh = [0u8; LEN_PKH];
        shake256(&pk, &mut pkh);

        let (c1_c2_wire, salt_wire) = ct_bytes.split_at(C1_BYTES + C2_BYTES);
        let (c1_wire, c2_wire) = c1_c2_wire.split_at(C1_BYTES);

        // Unpack B' (8 x 1344) and C (8 x 8), compute M = C - B' * S, decode mu'
        let mut bp = Zeroizing::new(unpack_u16_be(c1_wire, MBAR * N));
        let mut c_mat = Zeroizing::new(unpack_u16_be(c2_wire, MBAR * NBAR));

        let mut m_mat = Zeroizing::new([0u16; MBAR * NBAR]);
        for (bp_row, (c_row, m_row)) in bp.as_chunks::<N>().0.iter().zip(
            c_mat
                .as_chunks::<NBAR>()
                .0
                .iter()
                .zip(m_mat.as_chunks_mut::<NBAR>().0.iter_mut()),
        ) {
            for (st_row, (&c_val, m_slot)) in st
                .as_chunks::<N>()
                .0
                .iter()
                .zip(c_row.iter().zip(m_row.iter_mut()))
            {
                let mut acc = 0u16;
                for (&bp_ik, &st_jk) in bp_row.iter().zip(st_row.iter()) {
                    acc = acc.wrapping_add(bp_ik.wrapping_mul(st_jk));
                }
                *m_slot = c_val.wrapping_sub(acc);
            }
        }
        st.zeroize();
        bp.zeroize();
        c_mat.zeroize();

        let mut mu_prime = Zeroizing::new(decode_mu(&m_mat));
        m_mat.zeroize();

        // Recompute (seedSE' || k') and re-encrypt (c1' || c2')
        let mut seed_se_k = Zeroizing::new([0u8; LEN_SEED_SE + FRODO1344_SS_BYTES]);
        let mut h_g = Shake256Hasher::new();
        h_g.update(&pkh);
        h_g.update(&*mu_prime);
        h_g.update(salt_wire);
        h_g.finalize_xof(&mut *seed_se_k);
        let (seed_se_prime, k_prime) = seed_se_k.split_at(LEN_SEED_SE);

        let mut c1_c2_check = encrypt_pke(&seed_a, b_bytes, seed_se_prime, &mu_prime);
        mu_prime.zeroize();

        // Constant-time equality over c1 || c2 and constant-time select between k' and s
        let is_valid = c1_c2_wire.ct_eq(&c1_c2_check);
        c1_c2_check.zeroize();

        let mut k_final = Zeroizing::new([0u8; FRODO1344_SS_BYTES]);
        for ((dst, &s_b), &kp_b) in k_final.iter_mut().zip(s_slice.iter()).zip(k_prime.iter()) {
            *dst = u8::conditional_select(&s_b, &kp_b, is_valid);
        }
        seed_se_k.zeroize();

        let mut ss = [0u8; FRODO1344_SS_BYTES];
        let mut h_ss = Shake256Hasher::new();
        h_ss.update(ct_bytes);
        h_ss.update(&*k_final);
        h_ss.finalize_xof(&mut ss);
        k_final.zeroize();

        Ok(ss)
    }
}

/// Expands `(pk, S^T)` from `seed = s [32] || seedSE [64] || z [16]`.
fn keygen_internal(seed: &[u8; FRODO1344_SEED_BYTES]) -> (Vec<u8>, Vec<u16>) {
    let (_, rest) = seed.split_at(LEN_S);
    let (seed_se, z) = rest.split_at(LEN_SEED_SE);

    let mut seed_a = [0u8; LEN_SEED_A];
    shake256(z, &mut seed_a);

    // Sample r = SHAKE256(0x5F || seedSE, 2 * N * NBAR * 2 bytes)
    let total_samples = 2 * N * NBAR;
    let mut r_bytes = vec![0u8; total_samples * 2];
    let mut h_r = Shake256Hasher::new();
    h_r.update(&[0x5Fu8]);
    h_r.update(seed_se);
    h_r.finalize_xof(&mut r_bytes);

    let (r_st_bytes, r_e_bytes) = r_bytes.split_at(N * NBAR * 2);
    let st = sample_matrix(r_st_bytes, NBAR * N);
    let mut b_mat = sample_matrix(r_e_bytes, N * NBAR); // initialize B = E
    r_bytes.zeroize();

    // Row-by-row B += A * S where S_{k, j} = S^T_{j, k}
    let mut row_bytes = [0u8; N * 2];
    let mut row_a = [0u16; N];
    let mut row_in = [0u8; 2 + LEN_SEED_A];
    let (_, seed_slot) = row_in.split_at_mut(2);
    seed_slot.copy_from_slice(&seed_a);

    for (i, b_row) in b_mat.as_chunks_mut::<NBAR>().0.iter_mut().enumerate() {
        let (idx_slot, _) = row_in.split_at_mut(2);
        idx_slot.copy_from_slice(&(i as u16).to_le_bytes());
        libcrux_sha3::portable::shake128(&mut row_bytes, &row_in);
        decode_u16_le_into(&row_bytes, &mut row_a);

        for (st_row, b_ij) in st.as_chunks::<N>().0.iter().zip(b_row.iter_mut()) {
            let mut acc = *b_ij;
            for (&a_ik, &st_jk) in row_a.iter().zip(st_row.iter()) {
                acc = acc.wrapping_add(a_ik.wrapping_mul(st_jk));
            }
            *b_ij = acc;
        }
    }
    row_bytes.zeroize();
    row_a.zeroize();

    let mut pk = Vec::with_capacity(FRODO1344_PK_BYTES);
    pk.extend_from_slice(&seed_a);
    pack_u16_be(&b_mat, &mut pk);
    b_mat.zeroize();
    (pk, st)
}

/// Deterministic FrodoPKE encryption returning packed `c1 || c2`.
fn encrypt_pke(
    seed_a: &[u8; LEN_SEED_A],
    b_bytes: &[u8],
    seed_se: &[u8],
    mu: &[u8; FRODO1344_MU_BYTES],
) -> Vec<u8> {
    let total_samples = (2 * MBAR * N) + (MBAR * NBAR);
    let mut r_bytes = vec![0u8; total_samples * 2];
    let mut h_r = Shake256Hasher::new();
    h_r.update(&[0x96u8]);
    h_r.update(seed_se);
    h_r.finalize_xof(&mut r_bytes);

    let (r_sp_bytes, rem) = r_bytes.split_at(MBAR * N * 2);
    let (r_ep_bytes, r_epp_bytes) = rem.split_at(MBAR * N * 2);

    let mut sp = sample_matrix(r_sp_bytes, MBAR * N);
    let mut bp = sample_matrix(r_ep_bytes, MBAR * N); // initialize B' = E'
    let mut v_mat = sample_matrix(r_epp_bytes, MBAR * NBAR); // initialize V = E''
    r_bytes.zeroize();

    // Row-by-row B' += S' * A (accumulate row k of A across all 8 rows of B')
    let mut row_bytes = [0u8; N * 2];
    let mut row_a = [0u16; N];
    let mut row_in = [0u8; 2 + LEN_SEED_A];
    let (_, seed_slot) = row_in.split_at_mut(2);
    seed_slot.copy_from_slice(seed_a);

    for k in 0..N {
        let (idx_slot, _) = row_in.split_at_mut(2);
        idx_slot.copy_from_slice(&(k as u16).to_le_bytes());
        libcrux_sha3::portable::shake128(&mut row_bytes, &row_in);
        decode_u16_le_into(&row_bytes, &mut row_a);

        for (sp_row, bp_row) in sp
            .as_chunks::<N>()
            .0
            .iter()
            .zip(bp.as_chunks_mut::<N>().0.iter_mut())
        {
            let s_ik = sp_row.get(k).copied().unwrap_or(0);
            for (bp_ij, &a_kj) in bp_row.iter_mut().zip(row_a.iter()) {
                *bp_ij = bp_ij.wrapping_add(s_ik.wrapping_mul(a_kj));
            }
        }
    }
    row_bytes.zeroize();
    row_a.zeroize();

    // V += S' * B (streaming row k of packed B)
    let b_mat = unpack_u16_be(b_bytes, N * NBAR);
    for (k, b_row) in b_mat.as_chunks::<NBAR>().0.iter().enumerate() {
        for (sp_row, v_row) in sp
            .as_chunks::<N>()
            .0
            .iter()
            .zip(v_mat.as_chunks_mut::<NBAR>().0.iter_mut())
        {
            let s_ik = sp_row.get(k).copied().unwrap_or(0);
            for (v_ij, &b_kj) in v_row.iter_mut().zip(b_row.iter()) {
                *v_ij = v_ij.wrapping_add(s_ik.wrapping_mul(b_kj));
            }
        }
    }
    sp.zeroize();

    // C = V + Frodo.Encode(mu)
    let mut enc_mu = encode_mu(mu);
    for (v_ij, &e_ij) in v_mat.iter_mut().zip(enc_mu.iter()) {
        *v_ij = v_ij.wrapping_add(e_ij);
    }
    enc_mu.zeroize();

    let mut out = Vec::with_capacity(C1_BYTES + C2_BYTES);
    pack_u16_be(&bp, &mut out);
    pack_u16_be(&v_mat, &mut out);
    bp.zeroize();
    v_mat.zeroize();
    out
}

/// Constant-time inversion sampling (`Frodo.Sample`, Algorithm 5) with zero secret branches.
#[inline]
fn sample_chi_1344(r: u16) -> u16 {
    let t = u32::from(r >> 1);
    let mut e = 0u16;
    for &bound in &CDF_TABLE_1344 {
        // 1 iff t > bound, strictly branchless
        e = e.wrapping_add(((u32::from(bound).wrapping_sub(t)) >> 31) as u16);
    }
    let sign = r & 1;
    let mask = 0u16.wrapping_sub(sign);
    (e ^ mask).wrapping_add(sign)
}

fn sample_matrix(r_bytes: &[u8], count: usize) -> Vec<u16> {
    let mut out = Vec::with_capacity(count);
    let (pairs, _) = r_bytes.as_chunks::<2>();
    for &pair in pairs.iter().take(count) {
        out.push(sample_chi_1344(u16::from_le_bytes(pair)));
    }
    out
}

fn decode_u16_le_into(bytes: &[u8], dst: &mut [u16]) {
    let (pairs, _) = bytes.as_chunks::<2>();
    for (slot, &pair) in dst.iter_mut().zip(pairs.iter()) {
        *slot = u16::from_le_bytes(pair);
    }
}

/// `Frodo.Pack` for $D = 16$: big-endian `u16` serialization (Algorithm 3).
fn pack_u16_be(mat: &[u16], out: &mut Vec<u8>) {
    for &coeff in mat {
        out.extend_from_slice(&coeff.to_be_bytes());
    }
}

/// `Frodo.Unpack` for $D = 16$: big-endian `u16` deserialization (Algorithm 4).
fn unpack_u16_be(bytes: &[u8], count: usize) -> Vec<u16> {
    let mut out = Vec::with_capacity(count);
    let (pairs, _) = bytes.as_chunks::<2>();
    for &pair in pairs.iter().take(count) {
        out.push(u16::from_be_bytes(pair));
    }
    out
}

/// `Frodo.Encode` for $B = 4, D = 16$ (Algorithm 1): 2 nibbles per byte, low nibble first.
fn encode_mu(mu: &[u8; FRODO1344_MU_BYTES]) -> [u16; MBAR * NBAR] {
    let mut out = [0u16; MBAR * NBAR];
    let (pairs, _) = out.as_chunks_mut::<2>();
    for (&byte, pair) in mu.iter().zip(pairs.iter_mut()) {
        *pair = [u16::from(byte & 0x0F) << 12, u16::from(byte >> 4) << 12];
    }
    out
}

/// `Frodo.Decode` for $B = 4, D = 16$ (Algorithm 2): constant-time rounding $\lfloor x \cdot 2^4 / 2^{16} \rceil \bmod 16$.
fn decode_mu(mat: &[u16; MBAR * NBAR]) -> [u8; FRODO1344_MU_BYTES] {
    let mut mu = [0u8; FRODO1344_MU_BYTES];
    let (pairs, _) = mat.as_chunks::<2>();
    for (slot, &[lo_c, hi_c]) in mu.iter_mut().zip(pairs.iter()) {
        let lo = (lo_c.wrapping_add(1u16 << 11) >> 12) as u8 & 0x0F;
        let hi = (hi_c.wrapping_add(1u16 << 11) >> 12) as u8 & 0x0F;
        *slot = lo | (hi << 4);
    }
    mu
}
