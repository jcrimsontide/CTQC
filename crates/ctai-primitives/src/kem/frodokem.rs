//! ISO/IEC 18033-2 Amd 2 salted `FrodoKEM-1344-SHAKE` (`AlgId::FrodoKem1344Shake = 0x0021`).
//!
//! 100% constant-time, zero-`unsafe`, `#![no_std]` + `alloc` plain-LWE KEM over
//! $q = 2^{16}$, $n = 1344$, $\bar{m} = \bar{n} = 8$, $B = 4$, `len_salt = 64 B`,
//! `len_seedSE = 64 B`, backed by F*-verified `libcrux-sha3` (`SHAKE128` / `SHAKE256`).
//! Generates the $1344 \times 1344$ matrix $A$ in 4-row cache-tiled strips
//! (`4 × 2,688 B = 10,752 B` per 4-row `u16` tile plus `10,752 B` `SHAKE128` byte scratch)
//! on the fly so peak memory usage stays minimal even on constrained targets.

use alloc::boxed::Box;
use alloc::vec;
use alloc::vec::Vec;
use subtle::{ConditionallySelectable, ConstantTimeEq};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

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

/// Pre-expanded `FrodoKEM-1344-SHAKE` decapsulation key (`ZeroizeOnDrop`).
///
/// Caches `(s, S^T, seedA, B, pkh, pk)` and optionally the public $1344 \times 1344$ matrix $A$
/// (`3.45 MiB`, ISO/IEC 18033-2 §9.4) so repeated decapsulations eliminate `keygen_internal`,
/// `SHAKE256(pk)`, and (when matrix $A$ caching is enabled) all 1,344 `SHAKE128` row expansions.
/// Deliberately omits `Clone` and `Debug`.
#[derive(ZeroizeOnDrop)]
pub struct Frodo1344ExpandedKey {
    s: [u8; LEN_S],
    st: Zeroizing<Vec<u16>>,
    #[zeroize(skip)]
    seed_a: [u8; LEN_SEED_A],
    #[zeroize(skip)]
    pkh: [u8; LEN_PKH],
    #[zeroize(skip)]
    pk: Vec<u8>,
    #[zeroize(skip)]
    matrix_a: Option<Box<[u16]>>,
}

impl Frodo1344ExpandedKey {
    /// Expands `seed` (`s || seedSE || z`) once into a reusable `FrodoKEM-1344-SHAKE` key.
    pub fn from_seed(seed: &[u8; FRODO1344_SEED_BYTES]) -> Self {
        let _dit = DitGuard::enter();
        let (s_slice, _) = seed.split_at(LEN_S);
        let mut s = [0u8; LEN_S];
        s.copy_from_slice(s_slice);

        let (pk, st) = keygen_internal(seed);
        let mut seed_a = [0u8; LEN_SEED_A];
        if let Some(prefix) = pk.get(..LEN_SEED_A) {
            seed_a.copy_from_slice(prefix);
        }
        let mut pkh = [0u8; LEN_PKH];
        shake256(&pk, &mut pkh);

        Self {
            s,
            st,
            seed_a,
            pkh,
            pk,
            matrix_a: None,
        }
    }

    /// Pre-expands and caches the public $1344 \times 1344$ matrix $A$ (`3.45 MiB`,
    /// ISO/IEC 18033-2 §9.4) derived solely from public `seedA`, eliminating all 1,344
    /// `SHAKE128` row expansions on every subsequent decapsulation.
    pub fn with_cached_matrix_a(mut self) -> Self {
        self.cache_matrix_a();
        self
    }

    /// Populates the cached public $1344 \times 1344$ matrix $A$ (`3.45 MiB`) in place.
    pub fn cache_matrix_a(&mut self) {
        if self.matrix_a.is_none() {
            self.matrix_a = Some(expand_matrix_a(&self.seed_a));
        }
    }

    /// Returns `true` if the public matrix $A$ (`3.45 MiB`) is cached on this key.
    #[inline]
    pub const fn has_cached_matrix_a(&self) -> bool {
        self.matrix_a.is_some()
    }

    /// Returns the cached `21,520`-byte `FrodoKEM-1344-SHAKE` public key.
    #[inline]
    pub fn public_key_bytes(&self) -> &[u8] {
        &self.pk
    }

    /// Decapsulates `ct_bytes` using the cached `S^T` and `pkh` with constant-time FO rejection.
    pub fn decapsulate(&self, ct_bytes: &[u8]) -> Result<[u8; FRODO1344_SS_BYTES], CtaiError> {
        self.decapsulate_inner(ct_bytes, true)
    }

    /// Decapsulates `ct` sequentially on the caller thread without spawning worker threads.
    ///
    /// Intended for outer batch-parallel callers (such as multi-threaded FFI workers) to avoid
    /// nested thread fan-out while preserving identical constant-time FO implicit rejection.
    pub fn decapsulate_serial(&self, ct: &[u8]) -> Result<[u8; 32], CtaiError> {
        self.decapsulate_inner(ct, false)
    }

    fn decapsulate_inner(
        &self,
        ct_bytes: &[u8],
        allow_parallel: bool,
    ) -> Result<[u8; FRODO1344_SS_BYTES], CtaiError> {
        let _dit = DitGuard::enter();
        if ct_bytes.len() != FRODO1344_CT_BYTES {
            return Err(CtaiError::InvalidKeyLength);
        }
        let b_bytes = self
            .pk
            .get(LEN_SEED_A..)
            .ok_or(CtaiError::InvalidKeyLength)?;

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
            for (st_row, (&c_val, m_slot)) in self
                .st
                .as_chunks::<N>()
                .0
                .iter()
                .zip(c_row.iter().zip(m_row.iter_mut()))
            {
                *m_slot = c_val.wrapping_sub(dot_u16_1344(bp_row, st_row));
            }
        }
        bp.zeroize();
        c_mat.zeroize();

        let mut mu_prime = Zeroizing::new(decode_mu(&m_mat));
        m_mat.zeroize();

        // Recompute (seedSE' || k') and re-encrypt (c1' || c2')
        let mut seed_se_k = Zeroizing::new([0u8; LEN_SEED_SE + FRODO1344_SS_BYTES]);
        let mut h_g = Shake256Hasher::new();
        h_g.update(&self.pkh);
        h_g.update(&*mu_prime);
        h_g.update(salt_wire);
        h_g.finalize_xof(&mut *seed_se_k);
        let (seed_se_prime, k_prime) = seed_se_k.split_at(LEN_SEED_SE);

        let mut c1_c2_check = encrypt_pke(
            &self.seed_a,
            b_bytes,
            seed_se_prime,
            &mu_prime,
            self.matrix_a.as_deref(),
            allow_parallel,
        );
        mu_prime.zeroize();

        // Constant-time equality over c1 || c2 and constant-time select between k' and s
        let is_valid = c1_c2_wire.ct_eq(&c1_c2_check);
        c1_c2_check.zeroize();

        let mut k_final = Zeroizing::new([0u8; FRODO1344_SS_BYTES]);
        for ((dst, &s_b), &kp_b) in k_final.iter_mut().zip(self.s.iter()).zip(k_prime.iter()) {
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

        let mut seed_se_k = Zeroizing::new([0u8; LEN_SEED_SE + FRODO1344_SS_BYTES]);
        let mut h_g = Shake256Hasher::new();
        h_g.update(&pkh);
        h_g.update(mu);
        h_g.update(salt);
        h_g.finalize_xof(&mut *seed_se_k);
        let (seed_se, k_slice) = seed_se_k.split_at(LEN_SEED_SE);

        let mut c1_c2 = encrypt_pke(&seed_a, b_bytes, seed_se, mu, None, true);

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
        let expanded = Frodo1344ExpandedKey::from_seed(seed);
        expanded.decapsulate(ct_bytes)
    }
}

/// Generates 4 consecutive rows (`base_row..base_row+4`) of public matrix $A$ via `SHAKE128`.
///
/// Dispatches through [`crate::simd_accel::shake128_x4_frodo_rows`] (4-way AVX2 with
/// `#[target_feature(enable = "avx2")]` on `x86_64`, 2-way NEON on `aarch64`, or portable
/// scalar `keccak::f1600` fallback).
#[inline]
fn gen_4_rows_a(
    seed_a: &[u8; LEN_SEED_A],
    base_row: usize,
    out0: &mut [u16; N],
    out1: &mut [u16; N],
    out2: &mut [u16; N],
    out3: &mut [u16; N],
) {
    let mut in0 = [0u8; 2 + LEN_SEED_A];
    let mut in1 = [0u8; 2 + LEN_SEED_A];
    let mut in2 = [0u8; 2 + LEN_SEED_A];
    let mut in3 = [0u8; 2 + LEN_SEED_A];
    for (offset, buf) in [&mut in0, &mut in1, &mut in2, &mut in3]
        .into_iter()
        .enumerate()
    {
        let (idx_slot, seed_slot) = buf.split_at_mut(2);
        idx_slot.copy_from_slice(&((base_row + offset) as u16).to_le_bytes());
        seed_slot.copy_from_slice(seed_a);
    }

    let mut b0 = [0u8; N * 2];
    let mut b1 = [0u8; N * 2];
    let mut b2 = [0u8; N * 2];
    let mut b3 = [0u8; N * 2];

    crate::simd_accel::shake128_x4_frodo_rows(
        &in0, &in1, &in2, &in3, &mut b0, &mut b1, &mut b2, &mut b3,
    );
    decode_u16_le_into(&b0, out0);
    decode_u16_le_into(&b1, out1);
    decode_u16_le_into(&b2, out2);
    decode_u16_le_into(&b3, out3);
}

/// Auto-vectorized dot product over 1,344 `u16` elements (`mod 2^16`).
#[inline]
fn dot_u16_1344(a: &[u16; N], b: &[u16; N]) -> u16 {
    crate::simd_accel::frodo_dot_u16_1344(a, b)
}

/// 4-row cache-tiled accumulation `bp[i][j] += sum_{r=0..4} sp[i][k+r] * a_rows[r][j]`.
#[inline]
fn accum_4_rows_sp_a(
    sp_rows: &[[u16; N]],
    bp_rows: &mut [[u16; N]],
    k: usize,
    a0: &[u16; N],
    a1: &[u16; N],
    a2: &[u16; N],
    a3: &[u16; N],
) {
    crate::simd_accel::frodo_accum_4_rows(sp_rows, bp_rows, k, a0, a1, a2, a3);
}

/// Returns compile-time-constant `(worker_count, rows_per_worker)` with zero hardware divisions.
#[cfg(all(feature = "std", not(target_arch = "wasm32")))]
#[inline]
fn frodo_thread_split() -> (usize, usize) {
    let avail = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1);
    match avail {
        8.. => (8, N / 8), // 168 rows = 42 * 4
        4.. => (4, N / 4), // 336 rows = 84 * 4
        2.. => (2, N / 2), // 672 rows = 168 * 4
        _ => (1, N),
    }
}

#[cfg(all(feature = "std", not(target_arch = "wasm32")))]
#[inline]
fn fill_matrix_a_chunk(seed_a: &[u8; LEN_SEED_A], start_row: usize, chunk: &mut [u16]) {
    let (rows, _) = chunk.as_chunks_mut::<N>();
    for (blk_idx, [r0, r1, r2, r3]) in rows.as_chunks_mut::<4>().0.iter_mut().enumerate() {
        gen_4_rows_a(seed_a, start_row + blk_idx * 4, r0, r1, r2, r3);
    }
}

/// Pre-expands the entire public $1344 \times 1344$ matrix $A$ (`3.45 MiB`) from `seed_a`.
pub fn expand_matrix_a(seed_a: &[u8; LEN_SEED_A]) -> Box<[u16]> {
    let mut mat = vec![0u16; N * N];
    #[cfg(all(feature = "std", not(target_arch = "wasm32")))]
    {
        let (workers, rows_per_worker) = frodo_thread_split();
        if workers > 1 {
            let chunk_elems = rows_per_worker * N;
            let (first_chunk, rest_chunks) = mat.split_at_mut(chunk_elems);
            let completed = core::sync::atomic::AtomicU32::new(0);
            std::thread::scope(|scope| {
                let mut spawn_ok = true;
                for (w_idx, chunk) in rest_chunks.chunks_mut(chunk_elems).enumerate() {
                    if !spawn_ok {
                        break;
                    }
                    let start_row = (w_idx + 1) * rows_per_worker;
                    let done = &completed;
                    let bit = 1u32 << w_idx;
                    if std::thread::Builder::new()
                        .spawn_scoped(scope, move || {
                            let _dit = DitGuard::enter();
                            fill_matrix_a_chunk(seed_a, start_row, chunk);
                            done.fetch_or(bit, core::sync::atomic::Ordering::Release);
                        })
                        .is_err()
                    {
                        spawn_ok = false;
                    }
                }
                fill_matrix_a_chunk(seed_a, 0, first_chunk);
            });
            let mask = completed.load(core::sync::atomic::Ordering::Acquire);
            for (w_idx, chunk) in rest_chunks.chunks_mut(chunk_elems).enumerate() {
                if (mask & (1u32 << w_idx)) == 0 {
                    fill_matrix_a_chunk(seed_a, (w_idx + 1) * rows_per_worker, chunk);
                }
            }
            return mat.into_boxed_slice();
        }
    }

    let (rows, _) = mat.as_chunks_mut::<N>();
    for (blk_idx, [r0, r1, r2, r3]) in rows.as_chunks_mut::<4>().0.iter_mut().enumerate() {
        gen_4_rows_a(seed_a, blk_idx * 4, r0, r1, r2, r3);
    }
    mat.into_boxed_slice()
}

fn keygen_rows_range(
    seed_a: &[u8; LEN_SEED_A],
    st_rows: &[[u16; N]],
    start_row: usize,
    b_rows: &mut [[u16; NBAR]],
) {
    let mut a0 = [0u16; N];
    let mut a1 = [0u16; N];
    let mut a2 = [0u16; N];
    let mut a3 = [0u16; N];

    for (blk_idx, b_group) in b_rows.as_chunks_mut::<4>().0.iter_mut().enumerate() {
        let base_row = start_row + blk_idx * 4;
        gen_4_rows_a(seed_a, base_row, &mut a0, &mut a1, &mut a2, &mut a3);
        let a_group = [&a0, &a1, &a2, &a3];
        for (a_row, b_row) in a_group.into_iter().zip(b_group.iter_mut()) {
            for (st_row, b_ij) in st_rows.iter().zip(b_row.iter_mut()) {
                *b_ij = b_ij.wrapping_add(dot_u16_1344(a_row, st_row));
            }
        }
    }
}

/// Expands `(pk, S^T)` from `seed = s [32] || seedSE [64] || z [16]`.
fn keygen_internal(seed: &[u8; FRODO1344_SEED_BYTES]) -> (Vec<u8>, Zeroizing<Vec<u16>>) {
    let (_, rest) = seed.split_at(LEN_S);
    let (seed_se, z) = rest.split_at(LEN_SEED_SE);

    let mut seed_a = [0u8; LEN_SEED_A];
    shake256(z, &mut seed_a);

    // Sample r = SHAKE256(0x5F || seedSE, 2 * N * NBAR * 2 bytes)
    let total_samples = 2 * N * NBAR;
    let mut r_bytes = Zeroizing::new(vec![0u8; total_samples * 2]);
    let mut h_r = Shake256Hasher::new();
    h_r.update(&[0x5Fu8]);
    h_r.update(seed_se);
    h_r.finalize_xof(&mut r_bytes);

    let (r_st_bytes, r_e_bytes) = r_bytes.split_at(N * NBAR * 2);
    let st = Zeroizing::new(sample_matrix(r_st_bytes, NBAR * N));
    let mut b_mat = Zeroizing::new(sample_matrix(r_e_bytes, N * NBAR)); // initialize B = E
    r_bytes.zeroize();

    let (st_rows, _) = st.as_chunks::<N>();
    let (b_rows, _) = b_mat.as_chunks_mut::<NBAR>();

    #[cfg(all(feature = "std", not(target_arch = "wasm32")))]
    {
        let (workers, rows_per_worker) = frodo_thread_split();
        if workers > 1 {
            let (first_b, rest_b) = b_rows.split_at_mut(rows_per_worker);
            let completed = core::sync::atomic::AtomicU32::new(0);
            std::thread::scope(|scope| {
                let mut spawn_ok = true;
                for (w_idx, b_chunk) in rest_b.chunks_mut(rows_per_worker).enumerate() {
                    if !spawn_ok {
                        break;
                    }
                    let start_row = (w_idx + 1) * rows_per_worker;
                    let seed_ref = &seed_a;
                    let done = &completed;
                    let bit = 1u32 << w_idx;
                    if std::thread::Builder::new()
                        .spawn_scoped(scope, move || {
                            let _dit = DitGuard::enter();
                            keygen_rows_range(seed_ref, st_rows, start_row, b_chunk);
                            done.fetch_or(bit, core::sync::atomic::Ordering::Release);
                        })
                        .is_err()
                    {
                        spawn_ok = false;
                    }
                }
                keygen_rows_range(&seed_a, st_rows, 0, first_b);
            });
            let mask = completed.load(core::sync::atomic::Ordering::Acquire);
            for (w_idx, b_chunk) in rest_b.chunks_mut(rows_per_worker).enumerate() {
                if (mask & (1u32 << w_idx)) == 0 {
                    keygen_rows_range(&seed_a, st_rows, (w_idx + 1) * rows_per_worker, b_chunk);
                }
            }
        } else {
            keygen_rows_range(&seed_a, st_rows, 0, b_rows);
        }
    }
    #[cfg(not(all(feature = "std", not(target_arch = "wasm32"))))]
    {
        keygen_rows_range(&seed_a, st_rows, 0, b_rows);
    }

    let mut pk = Vec::with_capacity(FRODO1344_PK_BYTES);
    pk.extend_from_slice(&seed_a);
    pack_u16_be(&b_mat, &mut pk);
    b_mat.zeroize();
    (pk, st)
}

fn enc_rows_range_streamed(
    seed_a: &[u8; LEN_SEED_A],
    sp_rows: &[[u16; N]],
    start_row: usize,
    row_count: usize,
    bp_rows: &mut [[u16; N]],
) {
    let mut a0 = [0u16; N];
    let mut a1 = [0u16; N];
    let mut a2 = [0u16; N];
    let mut a3 = [0u16; N];

    let mut offset = 0usize;
    while offset < row_count {
        let k = start_row + offset;
        gen_4_rows_a(seed_a, k, &mut a0, &mut a1, &mut a2, &mut a3);
        accum_4_rows_sp_a(sp_rows, bp_rows, k, &a0, &a1, &a2, &a3);
        offset += 4;
    }
}

fn enc_rows_range_cached(
    a_rows: &[[u16; N]],
    sp_rows: &[[u16; N]],
    start_row: usize,
    bp_rows: &mut [[u16; N]],
) {
    for (blk_idx, [a0, a1, a2, a3]) in a_rows.as_chunks::<4>().0.iter().enumerate() {
        accum_4_rows_sp_a(sp_rows, bp_rows, start_row + blk_idx * 4, a0, a1, a2, a3);
    }
}

/// Deterministic FrodoPKE encryption returning packed `c1 || c2`.
fn encrypt_pke(
    seed_a: &[u8; LEN_SEED_A],
    b_bytes: &[u8],
    seed_se: &[u8],
    mu: &[u8; FRODO1344_MU_BYTES],
    cached_matrix_a: Option<&[u16]>,
    allow_parallel: bool,
) -> Vec<u8> {
    let total_samples = (2 * MBAR * N) + (MBAR * NBAR);
    let mut r_bytes = Zeroizing::new(vec![0u8; total_samples * 2]);
    let mut h_r = Shake256Hasher::new();
    h_r.update(&[0x96u8]);
    h_r.update(seed_se);
    h_r.finalize_xof(&mut r_bytes);

    let (r_sp_bytes, rem) = r_bytes.split_at(MBAR * N * 2);
    let (r_ep_bytes, r_epp_bytes) = rem.split_at(MBAR * N * 2);

    let mut sp = Zeroizing::new(sample_matrix(r_sp_bytes, MBAR * N));
    let mut bp = Zeroizing::new(sample_matrix(r_ep_bytes, MBAR * N)); // initialize B' = E'
    let mut v_mat = Zeroizing::new(sample_matrix(r_epp_bytes, MBAR * NBAR)); // initialize V = E''
    r_bytes.zeroize();

    // B' += S' * A (4-row tiled + 4-way AVX2/NEON SHAKE128 or cached Matrix A)
    {
        let (sp_rows, _) = sp.as_chunks::<N>();
        if let Some(a_flat) = cached_matrix_a {
            let (a_rows, _) = a_flat.as_chunks::<N>();
            let (bp_rows, _) = bp.as_chunks_mut::<N>();
            enc_rows_range_cached(a_rows, sp_rows, 0, bp_rows);
        } else {
            #[cfg(all(feature = "std", not(target_arch = "wasm32")))]
            {
                let (workers, rows_per_worker) = if allow_parallel {
                    frodo_thread_split()
                } else {
                    (1, N)
                };
                if workers > 1 {
                    let mut locals: Vec<Zeroizing<Vec<u16>>> = (0..workers - 1)
                        .map(|_| Zeroizing::new(vec![0u16; MBAR * N]))
                        .collect();
                    let completed = core::sync::atomic::AtomicU32::new(0);
                    {
                        let (bp_rows, _) = bp.as_chunks_mut::<N>();
                        std::thread::scope(|scope| {
                            let mut spawn_ok = true;
                            for (w_idx, local) in locals.iter_mut().enumerate() {
                                if !spawn_ok {
                                    break;
                                }
                                let start_row = (w_idx + 1) * rows_per_worker;
                                let seed_ref = seed_a;
                                let local_slice: &mut [u16] = local.as_mut_slice();
                                let done = &completed;
                                let bit = 1u32 << w_idx;
                                if std::thread::Builder::new()
                                    .spawn_scoped(scope, move || {
                                        let _dit = DitGuard::enter();
                                        let (local_rows, _) = local_slice.as_chunks_mut::<N>();
                                        enc_rows_range_streamed(
                                            seed_ref,
                                            sp_rows,
                                            start_row,
                                            rows_per_worker,
                                            local_rows,
                                        );
                                        done.fetch_or(bit, core::sync::atomic::Ordering::Release);
                                    })
                                    .is_err()
                                {
                                    spawn_ok = false;
                                }
                            }
                            enc_rows_range_streamed(seed_a, sp_rows, 0, rows_per_worker, bp_rows);
                        });
                    }
                    let mask = completed.load(core::sync::atomic::Ordering::Acquire);
                    for (w_idx, mut local) in locals.into_iter().enumerate() {
                        if (mask & (1u32 << w_idx)) != 0 {
                            for (dst, &src) in bp.iter_mut().zip(local.iter()) {
                                *dst = dst.wrapping_add(src);
                            }
                        } else {
                            let (bp_rows, _) = bp.as_chunks_mut::<N>();
                            enc_rows_range_streamed(
                                seed_a,
                                sp_rows,
                                (w_idx + 1) * rows_per_worker,
                                rows_per_worker,
                                bp_rows,
                            );
                        }
                        local.zeroize();
                    }
                } else {
                    let (bp_rows, _) = bp.as_chunks_mut::<N>();
                    enc_rows_range_streamed(seed_a, sp_rows, 0, N, bp_rows);
                }
            }
            #[cfg(not(all(feature = "std", not(target_arch = "wasm32"))))]
            {
                let _ = allow_parallel;
                let (bp_rows, _) = bp.as_chunks_mut::<N>();
                enc_rows_range_streamed(seed_a, sp_rows, 0, N, bp_rows);
            }
        }
    }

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
    let mut enc_mu = Zeroizing::new(encode_mu(mu));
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
