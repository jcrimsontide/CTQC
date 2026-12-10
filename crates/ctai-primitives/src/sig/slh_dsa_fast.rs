//! High-frequency SIMD & multi-core NIST FIPS 205 `SLH-DSA-SHAKE-256s` / `SLH-DSA-SHAKE-256f`
//! signing and verification engine (`#![no_std]` + `alloc`, `#![forbid(unsafe_code)]`).
//!
//! Produces **byte-for-byte identical** keys and signatures to FIPS 205 and `slh-dsa 0.2.0`
//! while accelerating throughput via:
//! - 4-way AVX2 (`libcrux-sha3::avx2::x4`) / 2-way NEON (`libcrux-sha3::neon::x2`) batched
//!   `SHAKE256` across WOTS+ chains, XMSS leaves, and FORS trees;
//! - Top-tree caching (`NIST SP 800-230 IPD` §3): Top-1 XMSS tree (`16 KiB`) for `256s` and
//!   Top-2 XMSS trees (`17 KiB`) for `256f`;
//! - Single-pass FORS + Hypertree computation (eliminating redundant `fors_pk_from_sig` and
//!   `xmss_pk_from_sig` passes during signing);
//! - Zero-division `AtomicUsize` work-stealing `std::thread::scope` parallelism across all
//!   independent FORS trees and XMSS hypertree layers (when compiled with `std`).

use alloc::boxed::Box;
use alloc::vec;
use alloc::vec::Vec;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::error::CtaiError;
use crate::hash::Shake256Hasher;
use crate::hw_guard::DitGuard;

const N: usize = 32;
const WOTS_LEN1: usize = 64;
const WOTS_LEN: usize = 67;
const WOTS_SIG_BYTES: usize = WOTS_LEN * N;

/// FIPS 205 `SLH-DSA-SHAKE-256{s,f}` parameter descriptor (both have `N = 32`, `W = 16`).
#[derive(Clone, Copy)]
pub(crate) struct SlhParams {
    pub h: usize,
    pub d: usize,
    pub h_prime: usize,
    pub k: usize,
    pub a: usize,
    pub m: usize,
    pub md: usize,
    pub sig_bytes: usize,
}

pub(crate) const PARAMS_256S: SlhParams = SlhParams {
    h: 64,
    d: 8,
    h_prime: 8,
    k: 22,
    a: 14,
    m: 47,
    md: 39,
    sig_bytes: 29_792,
};

pub(crate) const PARAMS_256F: SlhParams = SlhParams {
    h: 68,
    d: 17,
    h_prime: 4,
    k: 35,
    a: 9,
    m: 49,
    md: 40,
    sig_bytes: 49_856,
};

/// 32-byte FIPS 205 big-endian hash address (`ADRS`).
#[derive(Clone, Copy)]
struct Adrs([u8; 32]);

impl Adrs {
    #[inline]
    const fn zero() -> Self {
        Self([0u8; 32])
    }

    #[inline]
    fn set_u32(&mut self, offset: usize, val: u32) {
        if let Some(slot) = self.0.get_mut(offset..offset + 4) {
            slot.copy_from_slice(&val.to_be_bytes());
        }
    }

    #[inline]
    fn set_u64(&mut self, offset: usize, val: u64) {
        if let Some(slot) = self.0.get_mut(offset..offset + 8) {
            slot.copy_from_slice(&val.to_be_bytes());
        }
    }

    #[inline]
    fn wots_hash(layer: u32, tree: u64, key_pair: u32, chain: u32, hash: u32) -> Self {
        let mut a = Self::zero();
        a.set_u32(0, layer);
        a.set_u64(8, tree);
        a.set_u32(16, 0);
        a.set_u32(20, key_pair);
        a.set_u32(24, chain);
        a.set_u32(28, hash);
        a
    }

    #[inline]
    fn wots_pk(layer: u32, tree: u64, key_pair: u32) -> Self {
        let mut a = Self::zero();
        a.set_u32(0, layer);
        a.set_u64(8, tree);
        a.set_u32(16, 1);
        a.set_u32(20, key_pair);
        a
    }

    #[inline]
    fn hash_tree(layer: u32, tree: u64, height: u32, index: u32) -> Self {
        let mut a = Self::zero();
        a.set_u32(0, layer);
        a.set_u64(8, tree);
        a.set_u32(16, 2);
        a.set_u32(24, height);
        a.set_u32(28, index);
        a
    }

    #[inline]
    fn fors_tree(tree: u64, key_pair: u32, height: u32, index: u32) -> Self {
        let mut a = Self::zero();
        a.set_u64(8, tree);
        a.set_u32(16, 3);
        a.set_u32(20, key_pair);
        a.set_u32(24, height);
        a.set_u32(28, index);
        a
    }

    #[inline]
    fn fors_roots(tree: u64, key_pair: u32) -> Self {
        let mut a = Self::zero();
        a.set_u64(8, tree);
        a.set_u32(16, 4);
        a.set_u32(20, key_pair);
        a
    }

    #[inline]
    fn wots_prf(layer: u32, tree: u64, key_pair: u32, chain: u32) -> Self {
        let mut a = Self::zero();
        a.set_u32(0, layer);
        a.set_u64(8, tree);
        a.set_u32(16, 5);
        a.set_u32(20, key_pair);
        a.set_u32(24, chain);
        a
    }

    #[inline]
    fn fors_prf(tree: u64, key_pair: u32, index: u32) -> Self {
        let mut a = Self::zero();
        a.set_u64(8, tree);
        a.set_u32(16, 6);
        a.set_u32(20, key_pair);
        a.set_u32(28, index);
        a
    }
}

/// 4-way SIMD-batched `SHAKE256` (`out = 32 B`) over 4 equal-length inputs.
#[allow(clippy::too_many_arguments)]
#[inline]
fn shake256_32_x4(
    in0: &[u8],
    in1: &[u8],
    in2: &[u8],
    in3: &[u8],
    out0: &mut [u8; N],
    out1: &mut [u8; N],
    out2: &mut [u8; N],
    out3: &mut [u8; N],
) {
    crate::simd_accel::shake256_32_x4(in0, in1, in2, in3, out0, out1, out2, out3);
}

/// Single `SHAKE256` producing 32 bytes for `F(pk_seed, adrs, x)` or `PRF(pk_seed, adrs, sk_seed)`.
#[inline]
fn hash_96(pk_seed: &[u8; N], adrs: &Adrs, x: &[u8; N]) -> [u8; N] {
    let mut buf = [0u8; 96];
    let (p, rest) = buf.split_at_mut(32);
    let (a, d) = rest.split_at_mut(32);
    p.copy_from_slice(pk_seed);
    a.copy_from_slice(&adrs.0);
    d.copy_from_slice(x);
    crate::simd_accel::shake256_single_block_32(&buf)
}

/// Single `SHAKE256` producing 32 bytes for `H(pk_seed, adrs, left, right)`.
#[inline]
fn hash_128(pk_seed: &[u8; N], adrs: &Adrs, left: &[u8; N], right: &[u8; N]) -> [u8; N] {
    let mut buf = [0u8; 128];
    let (p, r1) = buf.split_at_mut(32);
    let (a, r2) = r1.split_at_mut(32);
    let (l, r) = r2.split_at_mut(32);
    p.copy_from_slice(pk_seed);
    a.copy_from_slice(&adrs.0);
    l.copy_from_slice(left);
    r.copy_from_slice(right);
    crate::simd_accel::shake256_single_block_32(&buf)
}

#[inline]
fn fill_96(buf: &mut [u8; 96], pk_seed: &[u8; N], adrs: &Adrs, data: &[u8; N]) {
    let (p, rest) = buf.split_at_mut(32);
    let (a, d) = rest.split_at_mut(32);
    p.copy_from_slice(pk_seed);
    a.copy_from_slice(&adrs.0);
    d.copy_from_slice(data);
}

#[inline]
fn fill_128(buf: &mut [u8; 128], pk_seed: &[u8; N], adrs: &Adrs, left: &[u8; N], right: &[u8; N]) {
    let (p, r1) = buf.split_at_mut(32);
    let (a, r2) = r1.split_at_mut(32);
    let (l, r) = r2.split_at_mut(32);
    p.copy_from_slice(pk_seed);
    a.copy_from_slice(&adrs.0);
    l.copy_from_slice(left);
    r.copy_from_slice(right);
}

/// Computes `WOTS+` chain lengths (`64` nibbles of `msg` + `3` checksum nibbles = `67`).
#[inline]
fn wots_chain_lengths(msg: &[u8; N]) -> [u8; WOTS_LEN] {
    let mut lens = [0u8; WOTS_LEN];
    let mut csum = 0u16;
    for (idx, &byte) in msg.iter().enumerate() {
        let hi = byte >> 4;
        let lo = byte & 0x0F;
        if let Some(slot) = lens.get_mut(idx * 2) {
            *slot = hi;
        }
        if let Some(slot) = lens.get_mut(idx * 2 + 1) {
            *slot = lo;
        }
        csum = csum.wrapping_add(u16::from(15u8.saturating_sub(hi)));
        csum = csum.wrapping_add(u16::from(15u8.saturating_sub(lo)));
    }
    let shifted = (csum << 4).to_be_bytes();
    if let Some(s) = lens.get_mut(WOTS_LEN1) {
        *s = shifted[0] >> 4;
    }
    if let Some(s) = lens.get_mut(WOTS_LEN1 + 1) {
        *s = shifted[0] & 0x0F;
    }
    if let Some(s) = lens.get_mut(WOTS_LEN1 + 2) {
        *s = shifted[1] >> 4;
    }
    lens
}

const WOTS_T_IN_BYTES: usize = 64 + WOTS_LEN * N;

/// Computes 4 independent `WOTS+` public keys (`key_pair = base_kp..base_kp+4`) in lockstep
/// via 4-way SIMD `SHAKE256` (zero secret-dependent control flow, reusing caller `t_bufs`).
#[allow(clippy::too_many_arguments)]
fn wots_pk_gen_4x(
    pk_seed: &[u8; N],
    sk_seed: &[u8; N],
    layer: u32,
    tree: u64,
    base_kp: u32,
    t_bufs: &mut [[u8; WOTS_T_IN_BYTES]; 4],
    out0: &mut [u8; N],
    out1: &mut [u8; N],
    out2: &mut [u8; N],
    out3: &mut [u8; N],
) {
    for (r, tb) in t_bufs.iter_mut().enumerate() {
        let pk_adrs = Adrs::wots_pk(layer, tree, base_kp + r as u32);
        let (p, rest) = tb.split_at_mut(32);
        let (a, _) = rest.split_at_mut(32);
        p.copy_from_slice(pk_seed);
        a.copy_from_slice(&pk_adrs.0);
    }

    let mut in0 = Zeroizing::new([0u8; 96]);
    let mut in1 = Zeroizing::new([0u8; 96]);
    let mut in2 = Zeroizing::new([0u8; 96]);
    let mut in3 = Zeroizing::new([0u8; 96]);

    let mut cur0 = Zeroizing::new([0u8; N]);
    let mut cur1 = Zeroizing::new([0u8; N]);
    let mut cur2 = Zeroizing::new([0u8; N]);
    let mut cur3 = Zeroizing::new([0u8; N]);

    let mut nxt0 = Zeroizing::new([0u8; N]);
    let mut nxt1 = Zeroizing::new([0u8; N]);
    let mut nxt2 = Zeroizing::new([0u8; N]);
    let mut nxt3 = Zeroizing::new([0u8; N]);

    for chain in 0..WOTS_LEN {
        let c = chain as u32;
        fill_96(
            &mut in0,
            pk_seed,
            &Adrs::wots_prf(layer, tree, base_kp, c),
            sk_seed,
        );
        fill_96(
            &mut in1,
            pk_seed,
            &Adrs::wots_prf(layer, tree, base_kp + 1, c),
            sk_seed,
        );
        fill_96(
            &mut in2,
            pk_seed,
            &Adrs::wots_prf(layer, tree, base_kp + 2, c),
            sk_seed,
        );
        fill_96(
            &mut in3,
            pk_seed,
            &Adrs::wots_prf(layer, tree, base_kp + 3, c),
            sk_seed,
        );
        shake256_32_x4(
            &*in0, &*in1, &*in2, &*in3, &mut cur0, &mut cur1, &mut cur2, &mut cur3,
        );

        for h in 0..15u32 {
            fill_96(
                &mut in0,
                pk_seed,
                &Adrs::wots_hash(layer, tree, base_kp, c, h),
                &cur0,
            );
            fill_96(
                &mut in1,
                pk_seed,
                &Adrs::wots_hash(layer, tree, base_kp + 1, c, h),
                &cur1,
            );
            fill_96(
                &mut in2,
                pk_seed,
                &Adrs::wots_hash(layer, tree, base_kp + 2, c, h),
                &cur2,
            );
            fill_96(
                &mut in3,
                pk_seed,
                &Adrs::wots_hash(layer, tree, base_kp + 3, c, h),
                &cur3,
            );
            shake256_32_x4(
                &*in0, &*in1, &*in2, &*in3, &mut nxt0, &mut nxt1, &mut nxt2, &mut nxt3,
            );
            *cur0 = *nxt0;
            *cur1 = *nxt1;
            *cur2 = *nxt2;
            *cur3 = *nxt3;
        }

        let off = 64 + chain * N;
        for (tb, val) in t_bufs.iter_mut().zip([&*cur0, &*cur1, &*cur2, &*cur3]) {
            if let Some(slot) = tb.get_mut(off..off + N) {
                slot.copy_from_slice(val);
            }
        }
    }

    let [b0, b1, b2, b3] = t_bufs;
    shake256_32_x4(b0, b1, b2, b3, out0, out1, out2, out3);
}

/// Computes a single `WOTS+` signature (`67 * 32 = 2,144 B`) batching 4 chains at a time.
fn wots_sign_4x(
    pk_seed: &[u8; N],
    sk_seed: &[u8; N],
    layer: u32,
    tree: u64,
    key_pair: u32,
    msg: &[u8; N],
    out_sig: &mut [u8],
) {
    let lens = wots_chain_lengths(msg);
    let mut in0 = Zeroizing::new([0u8; 96]);
    let mut in1 = Zeroizing::new([0u8; 96]);
    let mut in2 = Zeroizing::new([0u8; 96]);
    let mut in3 = Zeroizing::new([0u8; 96]);
    let mut cur = Zeroizing::new([[0u8; N]; 4]);
    let mut nxt = Zeroizing::new([[0u8; N]; 4]);

    let mut base = 0usize;
    while base < WOTS_LEN {
        let c0 = base;
        let c1 = (base + 1).min(WOTS_LEN - 1);
        let c2 = (base + 2).min(WOTS_LEN - 1);
        let c3 = (base + 3).min(WOTS_LEN - 1);
        let chains = [c0, c1, c2, c3];
        let steps = [
            lens.get(c0).copied().unwrap_or(0),
            lens.get(c1).copied().unwrap_or(0),
            lens.get(c2).copied().unwrap_or(0),
            lens.get(c3).copied().unwrap_or(0),
        ];

        fill_96(
            &mut in0,
            pk_seed,
            &Adrs::wots_prf(layer, tree, key_pair, c0 as u32),
            sk_seed,
        );
        fill_96(
            &mut in1,
            pk_seed,
            &Adrs::wots_prf(layer, tree, key_pair, c1 as u32),
            sk_seed,
        );
        fill_96(
            &mut in2,
            pk_seed,
            &Adrs::wots_prf(layer, tree, key_pair, c2 as u32),
            sk_seed,
        );
        fill_96(
            &mut in3,
            pk_seed,
            &Adrs::wots_prf(layer, tree, key_pair, c3 as u32),
            sk_seed,
        );
        let (c_a, c_b) = cur.split_at_mut(2);
        let (c0_ref, c1_ref) = c_a.split_at_mut(1);
        let (c2_ref, c3_ref) = c_b.split_at_mut(1);
        if let (Some(o0), Some(o1), Some(o2), Some(o3)) = (
            c0_ref.first_mut(),
            c1_ref.first_mut(),
            c2_ref.first_mut(),
            c3_ref.first_mut(),
        ) {
            shake256_32_x4(&*in0, &*in1, &*in2, &*in3, o0, o1, o2, o3);
        }

        let max_s = steps[0].max(steps[1]).max(steps[2]).max(steps[3]);
        for h in 0..u32::from(max_s) {
            let [c_v0, c_v1, c_v2, c_v3] = &*cur;
            fill_96(
                &mut in0,
                pk_seed,
                &Adrs::wots_hash(layer, tree, key_pair, c0 as u32, h),
                c_v0,
            );
            fill_96(
                &mut in1,
                pk_seed,
                &Adrs::wots_hash(layer, tree, key_pair, c1 as u32, h),
                c_v1,
            );
            fill_96(
                &mut in2,
                pk_seed,
                &Adrs::wots_hash(layer, tree, key_pair, c2 as u32, h),
                c_v2,
            );
            fill_96(
                &mut in3,
                pk_seed,
                &Adrs::wots_hash(layer, tree, key_pair, c3 as u32, h),
                c_v3,
            );
            let [o0, o1, o2, o3] = &mut *nxt;
            shake256_32_x4(&*in0, &*in1, &*in2, &*in3, o0, o1, o2, o3);
            for ((&s_lim, dst), src) in steps.iter().zip(cur.iter_mut()).zip(nxt.iter()) {
                if h < u32::from(s_lim) {
                    *dst = *src;
                }
            }
        }

        for lane in 0..4 {
            let idx = base + lane;
            if idx < WOTS_LEN {
                let off = idx * N;
                if let (Some(dst), Some(src)) = (out_sig.get_mut(off..off + N), cur.get(lane)) {
                    dst.copy_from_slice(src);
                }
            }
        }
        let _ = chains;
        base += 4;
    }
}

/// Recovers a `WOTS+` public key from a signature using 4-way SIMD batched chains.
fn wots_pk_from_sig_4x(
    pk_seed: &[u8; N],
    layer: u32,
    tree: u64,
    key_pair: u32,
    sig: &[u8],
    msg: &[u8; N],
) -> [u8; N] {
    let lens = wots_chain_lengths(msg);
    const T_IN_BYTES: usize = 64 + WOTS_LEN * N;
    let mut t_buf = [0u8; T_IN_BYTES];
    let pk_adrs = Adrs::wots_pk(layer, tree, key_pair);
    let (p, rest) = t_buf.split_at_mut(32);
    let (a, _) = rest.split_at_mut(32);
    p.copy_from_slice(pk_seed);
    a.copy_from_slice(&pk_adrs.0);

    let mut in0 = [0u8; 96];
    let mut in1 = [0u8; 96];
    let mut in2 = [0u8; 96];
    let mut in3 = [0u8; 96];
    let mut cur = [[0u8; N]; 4];
    let mut nxt = [[0u8; N]; 4];

    let mut base = 0usize;
    while base < WOTS_LEN {
        let cs = [
            base,
            (base + 1).min(WOTS_LEN - 1),
            (base + 2).min(WOTS_LEN - 1),
            (base + 3).min(WOTS_LEN - 1),
        ];
        let starts = [
            lens.get(cs[0]).copied().unwrap_or(0),
            lens.get(cs[1]).copied().unwrap_or(0),
            lens.get(cs[2]).copied().unwrap_or(0),
            lens.get(cs[3]).copied().unwrap_or(0),
        ];
        let rems = [
            15u8.saturating_sub(starts[0]),
            15u8.saturating_sub(starts[1]),
            15u8.saturating_sub(starts[2]),
            15u8.saturating_sub(starts[3]),
        ];
        for (&c_idx, dst) in cs.iter().zip(cur.iter_mut()) {
            let off = c_idx * N;
            if let Some(src) = sig.get(off..off + N) {
                dst.copy_from_slice(src);
            }
        }

        let max_r = rems[0].max(rems[1]).max(rems[2]).max(rems[3]);
        for step in 0..u32::from(max_r) {
            let [c_v0, c_v1, c_v2, c_v3] = &cur;
            fill_96(
                &mut in0,
                pk_seed,
                &Adrs::wots_hash(
                    layer,
                    tree,
                    key_pair,
                    cs[0] as u32,
                    u32::from(starts[0]) + step,
                ),
                c_v0,
            );
            fill_96(
                &mut in1,
                pk_seed,
                &Adrs::wots_hash(
                    layer,
                    tree,
                    key_pair,
                    cs[1] as u32,
                    u32::from(starts[1]) + step,
                ),
                c_v1,
            );
            fill_96(
                &mut in2,
                pk_seed,
                &Adrs::wots_hash(
                    layer,
                    tree,
                    key_pair,
                    cs[2] as u32,
                    u32::from(starts[2]) + step,
                ),
                c_v2,
            );
            fill_96(
                &mut in3,
                pk_seed,
                &Adrs::wots_hash(
                    layer,
                    tree,
                    key_pair,
                    cs[3] as u32,
                    u32::from(starts[3]) + step,
                ),
                c_v3,
            );
            let [o0, o1, o2, o3] = &mut nxt;
            shake256_32_x4(&in0, &in1, &in2, &in3, o0, o1, o2, o3);
            for ((&r_lim, dst), src) in rems.iter().zip(cur.iter_mut()).zip(nxt.iter()) {
                if step < u32::from(r_lim) {
                    *dst = *src;
                }
            }
        }

        for lane in 0..4 {
            let idx = base + lane;
            if idx < WOTS_LEN {
                let off = 64 + idx * N;
                if let (Some(dst), Some(src)) = (t_buf.get_mut(off..off + N), cur.get(lane)) {
                    dst.copy_from_slice(src);
                }
            }
        }
        base += 4;
    }

    let mut out = [0u8; N];
    let mut h = Shake256Hasher::new();
    h.update(&t_buf);
    h.finalize_xof(&mut out);
    out
}

/// Builds an entire 1-indexed XMSS Merkle tree (`2 * 2^h_prime` nodes; root at index `1`).
///
/// Uses 4-way SIMD for all `WOTS+` leaves and internal tree hashes (`cnt >= 4`), reusing one
/// scratch buffer across all leaf groups (zero per-leaf heap allocations).
fn build_xmss_tree(
    pk_seed: &[u8; N],
    sk_seed: &[u8; N],
    layer: u32,
    tree: u64,
    h_prime: usize,
) -> Vec<[u8; N]> {
    let leaves = 1usize << h_prime;
    let mut nodes = vec![[0u8; N]; 2 * leaves];

    // Level 0: generate leaves in groups of 4 (reusing a single boxed scratch buffer)
    if let Some(leaf_slice) = nodes.get_mut(leaves..2 * leaves) {
        let mut t_bufs = Box::new([[0u8; WOTS_T_IN_BYTES]; 4]);
        for (grp_idx, [o0, o1, o2, o3]) in leaf_slice.as_chunks_mut::<4>().0.iter_mut().enumerate()
        {
            wots_pk_gen_4x(
                pk_seed,
                sk_seed,
                layer,
                tree,
                (grp_idx * 4) as u32,
                &mut t_bufs,
                o0,
                o1,
                o2,
                o3,
            );
        }
    }

    // Internal levels z = 1..=h_prime
    let mut in0 = [0u8; 128];
    let mut in1 = [0u8; 128];
    let mut in2 = [0u8; 128];
    let mut in3 = [0u8; 128];

    for z in 1..=h_prime {
        let cnt = leaves >> z;
        let (parents_all, children_all) = nodes.split_at_mut(2 * cnt);
        let parents = parents_all.get_mut(cnt..2 * cnt);
        let children = children_all.get(..2 * cnt);
        if let (Some(p_slice), Some(c_slice)) = (parents, children) {
            if cnt >= 4 {
                for (grp_idx, ([p0, p1, p2, p3], [c0, c1, c2, c3, c4, c5, c6, c7])) in p_slice
                    .as_chunks_mut::<4>()
                    .0
                    .iter_mut()
                    .zip(c_slice.as_chunks::<8>().0.iter())
                    .enumerate()
                {
                    let base = (grp_idx * 4) as u32;
                    fill_128(
                        &mut in0,
                        pk_seed,
                        &Adrs::hash_tree(layer, tree, z as u32, base),
                        c0,
                        c1,
                    );
                    fill_128(
                        &mut in1,
                        pk_seed,
                        &Adrs::hash_tree(layer, tree, z as u32, base + 1),
                        c2,
                        c3,
                    );
                    fill_128(
                        &mut in2,
                        pk_seed,
                        &Adrs::hash_tree(layer, tree, z as u32, base + 2),
                        c4,
                        c5,
                    );
                    fill_128(
                        &mut in3,
                        pk_seed,
                        &Adrs::hash_tree(layer, tree, z as u32, base + 3),
                        c6,
                        c7,
                    );
                    shake256_32_x4(&in0, &in1, &in2, &in3, p0, p1, p2, p3);
                }
            } else {
                for (i, (p_slot, [l, r])) in p_slice
                    .iter_mut()
                    .zip(c_slice.as_chunks::<2>().0.iter())
                    .enumerate()
                {
                    *p_slot = hash_128(
                        pk_seed,
                        &Adrs::hash_tree(layer, tree, z as u32, i as u32),
                        l,
                        r,
                    );
                }
            }
        }
    }

    nodes
}

#[cfg(all(feature = "std", not(target_arch = "wasm32")))]
#[inline]
fn fill_xmss_leaf_chunk(
    pk_seed: &[u8; N],
    sk_seed: &[u8; N],
    layer: u32,
    tree: u64,
    start_kp: u32,
    chunk: &mut [[u8; N]],
) {
    let mut t_bufs = Box::new([[0u8; WOTS_T_IN_BYTES]; 4]);
    for (grp_idx, [o0, o1, o2, o3]) in chunk.as_chunks_mut::<4>().0.iter_mut().enumerate() {
        wots_pk_gen_4x(
            pk_seed,
            sk_seed,
            layer,
            tree,
            start_kp + (grp_idx * 4) as u32,
            &mut t_bufs,
            o0,
            o1,
            o2,
            o3,
        );
    }
}

/// Multi-core variant of [`build_xmss_tree`] used for large top-tree generation (`256s`, `256` leaves).
fn build_xmss_tree_parallel(
    pk_seed: &[u8; N],
    sk_seed: &[u8; N],
    layer: u32,
    tree: u64,
    h_prime: usize,
) -> Vec<[u8; N]> {
    let leaves = 1usize << h_prime;
    #[cfg(all(feature = "std", not(target_arch = "wasm32")))]
    if leaves >= 32 {
        let workers = std::thread::available_parallelism()
            .map(|n| n.get().min(8))
            .unwrap_or(1);
        if workers > 1 {
            let mut nodes = vec![[0u8; N]; 2 * leaves];
            // Level 0: split leaves into power-of-2 chunks of >= 4 leaves (zero hardware divisions)
            let chunk_leaves = match workers {
                8.. => leaves >> 3,
                4.. => leaves >> 2,
                _ => leaves >> 1,
            };
            if let Some(leaf_slice) = nodes.get_mut(leaves..2 * leaves) {
                let (first_chunk, rest_chunks) = leaf_slice.split_at_mut(chunk_leaves);
                let completed = core::sync::atomic::AtomicU32::new(0);
                std::thread::scope(|scope| {
                    let mut spawn_ok = true;
                    for (w_idx, chunk) in rest_chunks.chunks_mut(chunk_leaves).enumerate() {
                        if !spawn_ok {
                            break;
                        }
                        let start_kp = ((w_idx + 1) * chunk_leaves) as u32;
                        let done = &completed;
                        let bit = 1u32 << w_idx;
                        if std::thread::Builder::new()
                            .spawn_scoped(scope, move || {
                                let _dit = DitGuard::enter();
                                fill_xmss_leaf_chunk(
                                    pk_seed, sk_seed, layer, tree, start_kp, chunk,
                                );
                                done.fetch_or(bit, core::sync::atomic::Ordering::Release);
                            })
                            .is_err()
                        {
                            spawn_ok = false;
                        }
                    }
                    fill_xmss_leaf_chunk(pk_seed, sk_seed, layer, tree, 0, first_chunk);
                });
                let mask = completed.load(core::sync::atomic::Ordering::Acquire);
                for (w_idx, chunk) in rest_chunks.chunks_mut(chunk_leaves).enumerate() {
                    if (mask & (1u32 << w_idx)) == 0 {
                        let start_kp = ((w_idx + 1) * chunk_leaves) as u32;
                        fill_xmss_leaf_chunk(pk_seed, sk_seed, layer, tree, start_kp, chunk);
                    }
                }
            }

            let mut in0 = [0u8; 128];
            let mut in1 = [0u8; 128];
            let mut in2 = [0u8; 128];
            let mut in3 = [0u8; 128];
            for z in 1..=h_prime {
                let cnt = leaves >> z;
                let (parents_all, children_all) = nodes.split_at_mut(2 * cnt);
                if let (Some(p_slice), Some(c_slice)) = (
                    parents_all.get_mut(cnt..2 * cnt),
                    children_all.get(..2 * cnt),
                ) {
                    if cnt >= 4 {
                        for (grp_idx, ([p0, p1, p2, p3], [c0, c1, c2, c3, c4, c5, c6, c7])) in
                            p_slice
                                .as_chunks_mut::<4>()
                                .0
                                .iter_mut()
                                .zip(c_slice.as_chunks::<8>().0.iter())
                                .enumerate()
                        {
                            let base = (grp_idx * 4) as u32;
                            fill_128(
                                &mut in0,
                                pk_seed,
                                &Adrs::hash_tree(layer, tree, z as u32, base),
                                c0,
                                c1,
                            );
                            fill_128(
                                &mut in1,
                                pk_seed,
                                &Adrs::hash_tree(layer, tree, z as u32, base + 1),
                                c2,
                                c3,
                            );
                            fill_128(
                                &mut in2,
                                pk_seed,
                                &Adrs::hash_tree(layer, tree, z as u32, base + 2),
                                c4,
                                c5,
                            );
                            fill_128(
                                &mut in3,
                                pk_seed,
                                &Adrs::hash_tree(layer, tree, z as u32, base + 3),
                                c6,
                                c7,
                            );
                            shake256_32_x4(&in0, &in1, &in2, &in3, p0, p1, p2, p3);
                        }
                    } else {
                        for (i, (p_slot, [l, r])) in p_slice
                            .iter_mut()
                            .zip(c_slice.as_chunks::<2>().0.iter())
                            .enumerate()
                        {
                            *p_slot = hash_128(
                                pk_seed,
                                &Adrs::hash_tree(layer, tree, z as u32, i as u32),
                                l,
                                r,
                            );
                        }
                    }
                }
            }
            return nodes;
        }
    }
    let _ = leaves;
    build_xmss_tree(pk_seed, sk_seed, layer, tree, h_prime)
}
/// Extracts `h_prime` authentication path siblings and the root (`nodes[1]`) from a built XMSS tree.
#[inline]
fn extract_xmss_auth_and_root(
    nodes: &[[u8; N]],
    h_prime: usize,
    leaf_idx: u32,
    out_auth: &mut [[u8; N]],
) -> [u8; N] {
    let leaves = 1usize << h_prime;
    for (j, slot) in out_auth.iter_mut().take(h_prime).enumerate() {
        let sib = ((leaf_idx as usize) >> j) ^ 1;
        let tree_pos = (leaves >> j) + sib;
        if let Some(node) = nodes.get(tree_pos) {
            *slot = *node;
        }
    }
    nodes.get(1).copied().unwrap_or([0u8; N])
}

/// Single-pass 16-leaf-batched streaming FORS tree signer (`<= 1 KiB` stack, zero heap allocs).
///
/// Computes `sig_sk`, `auth[0..a]`, AND the tree `root` simultaneously using 4-way SIMD `SHAKE256`
/// for all leaves (`PRF` + `F`) and heights `1` and `2` (>97% of total FORS hashes).
#[allow(clippy::too_many_arguments)]
fn fors_sign_one_tree(
    pk_seed: &[u8; N],
    sk_seed: &[u8; N],
    idx_tree: u64,
    idx_leaf: u32,
    tree_i: u32,
    target_leaf: u32,
    a: usize,
    out_sk: &mut [u8; N],
    out_auth: &mut [[u8; N]],
) -> [u8; N] {
    let n_leaves = 1u32 << a;
    let base_leaf_global = tree_i << a;

    let mut in96 = Zeroizing::new([[0u8; 96]; 4]);
    let mut in128 = [[0u8; 128]; 4];
    let mut sk16 = Zeroizing::new([[0u8; N]; 16]);
    let mut lv0 = [[0u8; N]; 16];
    let mut lv1 = [[0u8; N]; 8];
    let mut lv2 = [[0u8; N]; 4];
    let mut lv3 = [[0u8; N]; 2];

    // Streaming treehash stack for heights >= 4 (max a = 14 -> max 11 active entries)
    let mut stack_nodes = [[0u8; N]; 16];
    let mut stack_heights = [0usize; 16];
    let mut sp = 0usize;

    let mut chunk_start = 0u32;
    while chunk_start < n_leaves {
        // 1. 16 FORS PRF calls in 4 x 4-way SIMD batches
        for grp in 0..4usize {
            let off = grp * 4;
            for lane in 0..4usize {
                let gidx = base_leaf_global + chunk_start + (off + lane) as u32;
                if let Some(buf) = in96.get_mut(lane) {
                    fill_96(
                        buf,
                        pk_seed,
                        &Adrs::fors_prf(idx_tree, idx_leaf, gidx),
                        sk_seed,
                    );
                }
            }
            let [i0, i1, i2, i3] = &*in96;
            if let Some(out_grp) = sk16.get_mut(off..off + 4)
                && let [o0, o1, o2, o3] = out_grp
            {
                shake256_32_x4(i0, i1, i2, i3, o0, o1, o2, o3);
            }
        }
        if target_leaf >= chunk_start && target_leaf < chunk_start + 16 {
            let rel = (target_leaf - chunk_start) as usize;
            if let Some(s) = sk16.get(rel) {
                *out_sk = *s;
            }
        }

        // 2. 16 FORS height-0 leaf hashes F() in 4 x 4-way SIMD batches
        for grp in 0..4usize {
            let off = grp * 4;
            for lane in 0..4usize {
                let gidx = base_leaf_global + chunk_start + (off + lane) as u32;
                if let (Some(buf), Some(sk_val)) = (in96.get_mut(lane), sk16.get(off + lane)) {
                    fill_96(
                        buf,
                        pk_seed,
                        &Adrs::fors_tree(idx_tree, idx_leaf, 0, gidx),
                        sk_val,
                    );
                }
            }
            let [i0, i1, i2, i3] = &*in96;
            if let Some(out_grp) = lv0.get_mut(off..off + 4)
                && let [o0, o1, o2, o3] = out_grp
            {
                shake256_32_x4(i0, i1, i2, i3, o0, o1, o2, o3);
            }
        }
        let sib0 = target_leaf ^ 1;
        if sib0 >= chunk_start
            && sib0 < chunk_start + 16
            && let (Some(dst), Some(src)) =
                (out_auth.first_mut(), lv0.get((sib0 - chunk_start) as usize))
        {
            *dst = *src;
        }

        // 3. Height 1: 16 -> 8 via 2 x 4-way SIMD batches
        let base_h1 = (tree_i << (a - 1)) + (chunk_start >> 1);
        for grp in 0..2usize {
            let off = grp * 4;
            for lane in 0..4usize {
                let p_idx = off + lane;
                if let (Some(buf), Some(l), Some(r)) = (
                    in128.get_mut(lane),
                    lv0.get(p_idx * 2),
                    lv0.get(p_idx * 2 + 1),
                ) {
                    fill_128(
                        buf,
                        pk_seed,
                        &Adrs::fors_tree(idx_tree, idx_leaf, 1, base_h1 + p_idx as u32),
                        l,
                        r,
                    );
                }
            }
            let [i0, i1, i2, i3] = &in128;
            if let Some(out_grp) = lv1.get_mut(off..off + 4)
                && let [o0, o1, o2, o3] = out_grp
            {
                shake256_32_x4(i0, i1, i2, i3, o0, o1, o2, o3);
            }
        }
        let sib1 = (target_leaf >> 1) ^ 1;
        let start1 = chunk_start >> 1;
        if sib1 >= start1
            && sib1 < start1 + 8
            && let (Some(dst), Some(src)) = (out_auth.get_mut(1), lv1.get((sib1 - start1) as usize))
        {
            *dst = *src;
        }

        // 4. Height 2: 8 -> 4 via 1 x 4-way SIMD batch
        let base_h2 = (tree_i << (a - 2)) + (chunk_start >> 2);
        for lane in 0..4usize {
            if let (Some(buf), Some(l), Some(r)) = (
                in128.get_mut(lane),
                lv1.get(lane * 2),
                lv1.get(lane * 2 + 1),
            ) {
                fill_128(
                    buf,
                    pk_seed,
                    &Adrs::fors_tree(idx_tree, idx_leaf, 2, base_h2 + lane as u32),
                    l,
                    r,
                );
            }
        }
        let [i0, i1, i2, i3] = &in128;
        let [o0, o1, o2, o3] = &mut lv2;
        shake256_32_x4(i0, i1, i2, i3, o0, o1, o2, o3);
        let sib2 = (target_leaf >> 2) ^ 1;
        let start2 = chunk_start >> 2;
        if sib2 >= start2
            && sib2 < start2 + 4
            && let (Some(dst), Some(src)) = (out_auth.get_mut(2), lv2.get((sib2 - start2) as usize))
        {
            *dst = *src;
        }

        // 5. Height 3: 4 -> 2
        let base_h3 = (tree_i << (a - 3)) + (chunk_start >> 3);
        lv3[0] = hash_128(
            pk_seed,
            &Adrs::fors_tree(idx_tree, idx_leaf, 3, base_h3),
            &lv2[0],
            &lv2[1],
        );
        lv3[1] = hash_128(
            pk_seed,
            &Adrs::fors_tree(idx_tree, idx_leaf, 3, base_h3 + 1),
            &lv2[2],
            &lv2[3],
        );
        let sib3 = (target_leaf >> 3) ^ 1;
        let start3 = chunk_start >> 3;
        if sib3 >= start3
            && sib3 < start3 + 2
            && let (Some(dst), Some(src)) = (out_auth.get_mut(3), lv3.get((sib3 - start3) as usize))
        {
            *dst = *src;
        }

        // 6. Height 4: 2 -> 1 subtree root, then collapse stack up to height a
        let mut cur_local = chunk_start >> 4;
        let mut cur_h = 4usize;
        let mut cur_node = hash_128(
            pk_seed,
            &Adrs::fors_tree(idx_tree, idx_leaf, 4, (tree_i << (a - 4)) + cur_local),
            &lv3[0],
            &lv3[1],
        );

        loop {
            if cur_h < a
                && cur_local == ((target_leaf >> cur_h) ^ 1)
                && let Some(dst) = out_auth.get_mut(cur_h)
            {
                *dst = cur_node;
            }
            if sp > 0 && stack_heights.get(sp - 1).copied() == Some(cur_h) {
                sp -= 1;
                let left = stack_nodes.get(sp).copied().unwrap_or([0u8; N]);
                cur_h += 1;
                cur_local >>= 1;
                cur_node = hash_128(
                    pk_seed,
                    &Adrs::fors_tree(
                        idx_tree,
                        idx_leaf,
                        cur_h as u32,
                        (tree_i << (a - cur_h)) + cur_local,
                    ),
                    &left,
                    &cur_node,
                );
            } else {
                if let (Some(ns), Some(hs)) = (stack_nodes.get_mut(sp), stack_heights.get_mut(sp)) {
                    *ns = cur_node;
                    *hs = cur_h;
                    sp += 1;
                }
                break;
            }
        }

        chunk_start += 16;
    }

    stack_nodes.first().copied().unwrap_or([0u8; N])
}

/// FIPS 205 Algorithm 3 `base_2b` for FORS digest extraction (zero hardware divisions).
fn base_2b_fors(md: &[u8], k: usize, a: usize) -> Vec<u32> {
    let mut out = Vec::with_capacity(k);
    let mask = (1usize << a) - 1;
    let mut bits = 0usize;
    let mut idx = 0usize;
    let mut total = 0usize;
    for _ in 0..k {
        while bits < a {
            let b = md.get(idx).copied().unwrap_or(0);
            total = (total << 8) | usize::from(b);
            bits += 8;
            idx += 1;
        }
        bits -= a;
        out.push(((total >> bits) & mask) as u32);
        total &= (1usize << bits) - 1;
    }
    out
}

/// Splits `H_msg` digest into `(md, idx_tree, idx_leaf)` matching FIPS 205 §10.2.1.
fn split_digest(digest: &[u8], params: SlhParams) -> (&[u8], u64, u32) {
    let md = digest.get(..params.md).unwrap_or(&[]);
    let idx_tree_bits = params.h - params.h_prime;
    let idx_tree_bytes_len = (idx_tree_bits + 7) >> 3;
    let idx_leaf_bytes_len = (params.h_prime + 7) >> 3;

    let mut tb = [0u8; 8];
    if let (Some(dst), Some(src)) = (
        tb.get_mut(8 - idx_tree_bytes_len..),
        digest.get(params.md..params.md + idx_tree_bytes_len),
    ) {
        dst.copy_from_slice(src);
    }
    let mut lb = [0u8; 4];
    if let (Some(dst), Some(src)) = (
        lb.get_mut(4 - idx_leaf_bytes_len..),
        digest.get(
            params.md + idx_tree_bytes_len..params.md + idx_tree_bytes_len + idx_leaf_bytes_len,
        ),
    ) {
        dst.copy_from_slice(src);
    }

    let tree_mask: u64 = 1u64
        .checked_shl(idx_tree_bits as u32)
        .unwrap_or(0)
        .wrapping_sub(1);
    let idx_tree = u64::from_be_bytes(tb) & tree_mask;
    let idx_leaf = u32::from_be_bytes(lb) & ((1u32 << params.h_prime) - 1);
    (md, idx_tree, idx_leaf)
}

/// Top-tree cache (`NIST SP 800-230 IPD` §3):
/// - `256s`: caches layer `7` (256 leaves = `16 KiB`)
/// - `256f`: caches layer `16` (`1 KiB`) + all 16 subtrees of layer `15` (`16 KiB`)
#[derive(Zeroize)]
struct TopTreeCache {
    top_tree: Vec<[u8; N]>,
    second_layer_trees: Vec<Vec<[u8; N]>>,
}

/// Pre-expanded high-frequency `SLH-DSA-SHAKE-256{s,f}` signing key (`ZeroizeOnDrop`).
pub(crate) struct FastSlhSigningKey {
    params: SlhParams,
    sk_seed: [u8; N],
    sk_prf: [u8; N],
    pk_seed: [u8; N],
    pk_root: [u8; N],
    vk_bytes: [u8; 64],
    cache: TopTreeCache,
}

impl Drop for FastSlhSigningKey {
    fn drop(&mut self) {
        self.sk_seed.zeroize();
        self.sk_prf.zeroize();
        self.cache.zeroize();
    }
}

impl ZeroizeOnDrop for FastSlhSigningKey {}

impl FastSlhSigningKey {
    /// Expands a `96`-byte seed (`SK.seed || SK.prf || PK.seed`) and builds the top-tree cache.
    pub(crate) fn from_seed(params: SlhParams, seed: &[u8; 96]) -> Self {
        let _dit = DitGuard::enter();
        let mut sk_seed = [0u8; N];
        let mut sk_prf = [0u8; N];
        let mut pk_seed = [0u8; N];
        let (s0, rest) = seed.split_at(32);
        let (s1, s2) = rest.split_at(32);
        sk_seed.copy_from_slice(s0);
        sk_prf.copy_from_slice(s1);
        pk_seed.copy_from_slice(s2);

        let top_layer = (params.d - 1) as u32;
        let top_tree = build_xmss_tree_parallel(&pk_seed, &sk_seed, top_layer, 0, params.h_prime);
        let pk_root = top_tree.get(1).copied().unwrap_or([0u8; N]);

        // For 256f (h' = 4, 16 leaves/tree), also cache all 16 layer-(d-2) subtrees (16 KiB total)
        let second_layer_trees = if params.h_prime == 4 {
            let second_layer = (params.d - 2) as u32;
            #[cfg(all(feature = "std", not(target_arch = "wasm32")))]
            {
                let mut trees: Vec<Vec<[u8; N]>> = (0..16).map(|_| Vec::new()).collect();
                let workers = std::thread::available_parallelism()
                    .map(|n| n.get().min(8))
                    .unwrap_or(1);
                if workers > 1 {
                    let next_idx = core::sync::atomic::AtomicUsize::new(0);
                    let slots: Vec<std::sync::Mutex<Vec<[u8; N]>>> =
                        (0..16).map(|_| std::sync::Mutex::new(Vec::new())).collect();
                    let run_second_layer =
                        |ni: &core::sync::atomic::AtomicUsize,
                         sl: &[std::sync::Mutex<Vec<[u8; N]>>]| {
                            loop {
                                let t = ni.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
                                if t >= 16 {
                                    break;
                                }
                                let tr = build_xmss_tree(
                                    &pk_seed,
                                    &sk_seed,
                                    second_layer,
                                    t as u64,
                                    params.h_prime,
                                );
                                if let Some(m) = sl.get(t)
                                    && let Ok(mut g) = m.lock()
                                {
                                    *g = tr;
                                }
                            }
                        };
                    std::thread::scope(|scope| {
                        for _ in 0..workers.saturating_sub(1) {
                            let ni = &next_idx;
                            let sl = &slots;
                            if std::thread::Builder::new()
                                .spawn_scoped(scope, move || {
                                    let _dit = DitGuard::enter();
                                    run_second_layer(ni, sl);
                                })
                                .is_err()
                            {
                                break;
                            }
                        }
                        run_second_layer(&next_idx, &slots);
                    });
                    for (dst, m) in trees.iter_mut().zip(slots) {
                        if let Ok(g) = m.into_inner() {
                            *dst = g;
                        }
                    }
                    trees
                } else {
                    (0..16u64)
                        .map(|t| {
                            build_xmss_tree(&pk_seed, &sk_seed, second_layer, t, params.h_prime)
                        })
                        .collect()
                }
            }
            #[cfg(not(all(feature = "std", not(target_arch = "wasm32"))))]
            {
                (0..16u64)
                    .map(|t| build_xmss_tree(&pk_seed, &sk_seed, second_layer, t, params.h_prime))
                    .collect()
            }
        } else {
            Vec::new()
        };

        let mut vk_bytes = [0u8; 64];
        let (v0, v1) = vk_bytes.split_at_mut(32);
        v0.copy_from_slice(&pk_seed);
        v1.copy_from_slice(&pk_root);

        Self {
            params,
            sk_seed,
            sk_prf,
            pk_seed,
            pk_root,
            vk_bytes,
            cache: TopTreeCache {
                top_tree,
                second_layer_trees,
            },
        }
    }

    #[inline]
    pub(crate) const fn vk_bytes(&self) -> &[u8; 64] {
        &self.vk_bytes
    }

    /// Recomputes a fresh `SHA3-256` integrity digest over all live DRAM signing key state
    /// (`params || SK.seed || SK.prf || PK.seed || PK.root || vk_bytes || cached top XMSS trees`)
    /// to detect Rowhammer / DRAM bit-flips (`SLasH-DSA arXiv:2509.13048`).
    pub(crate) fn compute_integrity_digest(&self) -> [u8; 32] {
        let mut total = 20 + 8 * 8 + 32 * 4 + 64 + self.cache.top_tree.len() * N;
        for tr in &self.cache.second_layer_trees {
            total = total.saturating_add(tr.len() * N);
        }
        let mut buf = Zeroizing::new(Vec::with_capacity(total));
        buf.extend_from_slice(b"CTAI-SLH-FAST-KEY-v1");
        for field in [
            self.params.h,
            self.params.d,
            self.params.h_prime,
            self.params.k,
            self.params.a,
            self.params.m,
            self.params.md,
            self.params.sig_bytes,
        ] {
            buf.extend_from_slice(&(field as u64).to_be_bytes());
        }
        buf.extend_from_slice(&self.sk_seed);
        buf.extend_from_slice(&self.sk_prf);
        buf.extend_from_slice(&self.pk_seed);
        buf.extend_from_slice(&self.pk_root);
        buf.extend_from_slice(&self.vk_bytes);
        for node in &self.cache.top_tree {
            buf.extend_from_slice(node);
        }
        for tr in &self.cache.second_layer_trees {
            for node in tr {
                buf.extend_from_slice(node);
            }
        }
        crate::hash::sha3_256(&buf)
    }

    /// Test-only helper simulating a single-bit DRAM / Rowhammer flip inside the cached top XMSS tree.
    #[cfg(any(test, feature = "deterministic-testing"))]
    pub(crate) fn flip_cache_bit_for_test(&mut self, node_idx: usize, bit_mask: u8) {
        if let Some(node) = self.cache.top_tree.get_mut(node_idx)
            && let Some(first) = node.first_mut()
        {
            *first ^= bit_mask;
        }
    }

    /// Computes a FIPS 205 pure `SLH-DSA-SHAKE-256{s,f}` signature with native `ctx` (`<= 255 B`).
    pub(crate) fn sign_with_context_unverified(
        &self,
        message: &[u8],
        ctx: &[u8],
        opt_rand: Option<&[u8; 32]>,
    ) -> Result<Vec<u8>, CtaiError> {
        let _dit = DitGuard::enter();
        let ctx_len = u8::try_from(ctx.len()).map_err(|_| CtaiError::InvalidKeyLength)?;
        let rand = opt_rand.unwrap_or(&self.pk_seed);
        let p = self.params;

        // 1. R = PRF_msg(SK.prf, opt_rand, 0x00 || u8(|ctx|) || ctx || msg)
        let mut r_rand = [0u8; N];
        {
            let mut h = Shake256Hasher::new();
            h.update(&self.sk_prf);
            h.update(rand);
            h.update(&[0u8, ctx_len]);
            h.update(ctx);
            h.update(message);
            h.finalize_xof(&mut r_rand);
        }

        // 2. digest = H_msg(R, PK.seed, PK.root, 0x00 || u8(|ctx|) || ctx || msg)
        let mut digest = [0u8; 64];
        if let Some(d_slice) = digest.get_mut(..p.m) {
            let mut h = Shake256Hasher::new();
            h.update(&r_rand);
            h.update(&self.pk_seed);
            h.update(&self.pk_root);
            h.update(&[0u8, ctx_len]);
            h.update(ctx);
            h.update(message);
            h.finalize_xof(d_slice);
        }

        let (md, idx_tree, idx_leaf) = split_digest(&digest, p);
        let fors_indices = base_2b_fors(md, p.k, p.a);

        // Precompute (layer_tree[j], layer_leaf[j]) for all d layers so all XMSS trees are independent!
        let mut layer_trees = [0u64; 17];
        let mut layer_leaves = [0u32; 17];
        {
            let mut cur_t = idx_tree;
            let mut cur_l = idx_leaf;
            let leaf_mask = (1u64 << p.h_prime) - 1;
            for j in 0..p.d {
                if let (Some(ts), Some(ls)) = (layer_trees.get_mut(j), layer_leaves.get_mut(j)) {
                    *ts = cur_t;
                    *ls = cur_l;
                }
                cur_l = (cur_t & leaf_mask) as u32;
                cur_t >>= p.h_prime;
            }
        }

        let has_second_cache = !self.cache.second_layer_trees.is_empty();
        let uncached_layers = if has_second_cache { p.d - 2 } else { p.d - 1 };

        // Storage for FORS outputs and XMSS layer auths + roots
        let mut fors_sks = Zeroizing::new(vec![[0u8; N]; p.k]);
        let mut fors_auths: Vec<Vec<[u8; N]>> = (0..p.k).map(|_| vec![[0u8; N]; p.a]).collect();
        let mut fors_roots = vec![[0u8; N]; p.k];

        let mut xmss_auths: Vec<Vec<[u8; N]>> =
            (0..p.d).map(|_| vec![[0u8; N]; p.h_prime]).collect();
        let mut xmss_roots = vec![[0u8; N]; p.d];

        // Fill cached top layer(s) in O(1)
        let top_j = p.d - 1;
        if let (Some(auth_dst), Some(root_dst)) =
            (xmss_auths.get_mut(top_j), xmss_roots.get_mut(top_j))
        {
            let leaf = layer_leaves.get(top_j).copied().unwrap_or(0);
            *root_dst = extract_xmss_auth_and_root(&self.cache.top_tree, p.h_prime, leaf, auth_dst);
        }
        if has_second_cache {
            let sec_j = p.d - 2;
            let sec_tree = layer_trees.get(sec_j).copied().unwrap_or(0) as usize;
            let sec_leaf = layer_leaves.get(sec_j).copied().unwrap_or(0);
            if let (Some(cached_tr), Some(auth_dst), Some(root_dst)) = (
                self.cache.second_layer_trees.get(sec_tree),
                xmss_auths.get_mut(sec_j),
                xmss_roots.get_mut(sec_j),
            ) {
                *root_dst = extract_xmss_auth_and_root(cached_tr, p.h_prime, sec_leaf, auth_dst);
            }
        }

        // 3. Execute ALL K FORS trees + ALL uncached XMSS trees in ONE parallel work-stealing pool!
        let total_jobs = p.k + uncached_layers;
        #[cfg(all(feature = "std", not(target_arch = "wasm32")))]
        {
            let workers = std::thread::available_parallelism()
                .map(|n| n.get().min(8))
                .unwrap_or(1);
            if workers > 1 {
                #[derive(Zeroize)]
                struct ForsTreeOut {
                    sk: [u8; N],
                    auth: Vec<[u8; N]>,
                    root: [u8; N],
                }
                type XmssTreeOut = (Vec<[u8; N]>, [u8; N]);

                let next_job = core::sync::atomic::AtomicUsize::new(0);
                let fors_out: Vec<std::sync::Mutex<Zeroizing<ForsTreeOut>>> = (0..p.k)
                    .map(|_| {
                        std::sync::Mutex::new(Zeroizing::new(ForsTreeOut {
                            sk: [0u8; N],
                            auth: Vec::new(),
                            root: [0u8; N],
                        }))
                    })
                    .collect();
                let xmss_out: Vec<std::sync::Mutex<XmssTreeOut>> = (0..uncached_layers)
                    .map(|_| std::sync::Mutex::new((Vec::new(), [0u8; N])))
                    .collect();

                let run_worker =
                    |nj: &core::sync::atomic::AtomicUsize,
                     fo: &[std::sync::Mutex<Zeroizing<ForsTreeOut>>],
                     xo: &[std::sync::Mutex<XmssTreeOut>]| {
                        loop {
                            let job = nj.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
                            if job >= total_jobs {
                                break;
                            }
                            if job < uncached_layers {
                                let j = job;
                                let tr_id = layer_trees.get(j).copied().unwrap_or(0);
                                let lf_id = layer_leaves.get(j).copied().unwrap_or(0);
                                let nodes = build_xmss_tree(
                                    &self.pk_seed,
                                    &self.sk_seed,
                                    j as u32,
                                    tr_id,
                                    p.h_prime,
                                );
                                let mut auth = vec![[0u8; N]; p.h_prime];
                                let root =
                                    extract_xmss_auth_and_root(&nodes, p.h_prime, lf_id, &mut auth);
                                if let Some(m) = xo.get(j)
                                    && let Ok(mut g) = m.lock()
                                {
                                    *g = (auth, root);
                                }
                            } else {
                                let fors_i = job - uncached_layers;
                                let target = fors_indices.get(fors_i).copied().unwrap_or(0);
                                let mut sk = Zeroizing::new([0u8; N]);
                                let mut auth = vec![[0u8; N]; p.a];
                                let root = fors_sign_one_tree(
                                    &self.pk_seed,
                                    &self.sk_seed,
                                    idx_tree,
                                    idx_leaf,
                                    fors_i as u32,
                                    target,
                                    p.a,
                                    &mut sk,
                                    &mut auth,
                                );
                                if let Some(m) = fo.get(fors_i)
                                    && let Ok(mut g) = m.lock()
                                {
                                    *g = Zeroizing::new(ForsTreeOut {
                                        sk: *sk,
                                        auth,
                                        root,
                                    });
                                }
                            }
                        }
                    };

                std::thread::scope(|scope| {
                    for _ in 0..workers.saturating_sub(1) {
                        let nj = &next_job;
                        let fo = &fors_out;
                        let xo = &xmss_out;
                        if std::thread::Builder::new()
                            .spawn_scoped(scope, move || {
                                let _dit = DitGuard::enter();
                                run_worker(nj, fo, xo);
                            })
                            .is_err()
                        {
                            break;
                        }
                    }
                    run_worker(&next_job, &fors_out, &xmss_out);
                });

                for (i, m) in fors_out.into_iter().enumerate() {
                    if let Ok(mut entry) = m.into_inner() {
                        if let Some(dst) = fors_sks.get_mut(i) {
                            *dst = entry.sk;
                        }
                        if let Some(dst) = fors_auths.get_mut(i) {
                            *dst = core::mem::take(&mut entry.auth);
                        }
                        if let Some(dst) = fors_roots.get_mut(i) {
                            *dst = entry.root;
                        }
                    }
                }
                for (j, m) in xmss_out.into_iter().enumerate() {
                    if let Ok((auth, root)) = m.into_inner() {
                        if let Some(dst) = xmss_auths.get_mut(j) {
                            *dst = auth;
                        }
                        if let Some(dst) = xmss_roots.get_mut(j) {
                            *dst = root;
                        }
                    }
                }
            } else {
                self.run_trees_sequential(
                    idx_tree,
                    idx_leaf,
                    &fors_indices,
                    &layer_trees,
                    &layer_leaves,
                    uncached_layers,
                    &mut fors_sks,
                    &mut fors_auths,
                    &mut fors_roots,
                    &mut xmss_auths,
                    &mut xmss_roots,
                );
            }
        }
        #[cfg(not(all(feature = "std", not(target_arch = "wasm32"))))]
        {
            let _ = total_jobs;
            self.run_trees_sequential(
                idx_tree,
                idx_leaf,
                &fors_indices,
                &layer_trees,
                &layer_leaves,
                uncached_layers,
                &mut fors_sks,
                &mut fors_auths,
                &mut fors_roots,
                &mut xmss_auths,
                &mut xmss_roots,
            );
        }

        // 4. Compute fors_pk = T_k(PK.seed, FORS_ROOTS, fors_roots[0..k])
        let mut fors_pk = [0u8; N];
        {
            let mut h = Shake256Hasher::new();
            h.update(&self.pk_seed);
            h.update(&Adrs::fors_roots(idx_tree, idx_leaf).0);
            for r in &fors_roots {
                h.update(r);
            }
            h.finalize_xof(&mut fors_pk);
        }

        // 5. Serialize complete FIPS 205 signature: R || FORS_sig || HT_sig
        let mut sig = Vec::with_capacity(p.sig_bytes);
        sig.extend_from_slice(&r_rand);
        for (sk, auth) in fors_sks.iter().zip(fors_auths.iter()) {
            sig.extend_from_slice(sk);
            for node in auth {
                sig.extend_from_slice(node);
            }
        }

        // Sign each layer j with WOTS+(msg_j) where msg_0 = fors_pk and msg_j = xmss_roots[j-1]
        let mut wots_buf = Box::new([0u8; WOTS_SIG_BYTES]);
        for j in 0..p.d {
            let msg_j: &[u8; N] = if j == 0 {
                &fors_pk
            } else {
                xmss_roots.get(j - 1).unwrap_or(&fors_pk)
            };
            let tr_id = layer_trees.get(j).copied().unwrap_or(0);
            let lf_id = layer_leaves.get(j).copied().unwrap_or(0);
            wots_sign_4x(
                &self.pk_seed,
                &self.sk_seed,
                j as u32,
                tr_id,
                lf_id,
                msg_j,
                &mut *wots_buf,
            );
            sig.extend_from_slice(&*wots_buf);
            if let Some(auth) = xmss_auths.get(j) {
                for node in auth {
                    sig.extend_from_slice(node);
                }
            }
        }
        wots_buf.zeroize();

        Ok(sig)
    }

    #[allow(clippy::too_many_arguments)]
    fn run_trees_sequential(
        &self,
        idx_tree: u64,
        idx_leaf: u32,
        fors_indices: &[u32],
        layer_trees: &[u64; 17],
        layer_leaves: &[u32; 17],
        uncached_layers: usize,
        fors_sks: &mut [[u8; N]],
        fors_auths: &mut [Vec<[u8; N]>],
        fors_roots: &mut [[u8; N]],
        xmss_auths: &mut [Vec<[u8; N]>],
        xmss_roots: &mut [[u8; N]],
    ) {
        let p = self.params;
        for i in 0..p.k {
            let target = fors_indices.get(i).copied().unwrap_or(0);
            if let (Some(sk_dst), Some(auth_dst), Some(root_dst)) = (
                fors_sks.get_mut(i),
                fors_auths.get_mut(i),
                fors_roots.get_mut(i),
            ) {
                *root_dst = fors_sign_one_tree(
                    &self.pk_seed,
                    &self.sk_seed,
                    idx_tree,
                    idx_leaf,
                    i as u32,
                    target,
                    p.a,
                    sk_dst,
                    auth_dst,
                );
            }
        }
        for j in 0..uncached_layers {
            let tr_id = layer_trees.get(j).copied().unwrap_or(0);
            let lf_id = layer_leaves.get(j).copied().unwrap_or(0);
            let nodes = build_xmss_tree(&self.pk_seed, &self.sk_seed, j as u32, tr_id, p.h_prime);
            if let (Some(auth_dst), Some(root_dst)) = (xmss_auths.get_mut(j), xmss_roots.get_mut(j))
            {
                *root_dst = extract_xmss_auth_and_root(&nodes, p.h_prime, lf_id, auth_dst);
            }
        }
    }
}

/// Fast 4-way SIMD FIPS 205 verifier for `SLH-DSA-SHAKE-256{s,f}` with native `ctx` (`<= 255 B`).
pub(crate) fn verify_fast(
    params: SlhParams,
    vk_bytes: &[u8],
    message: &[u8],
    ctx: &[u8],
    sig_bytes: &[u8],
) -> Result<(), CtaiError> {
    let ctx_len = u8::try_from(ctx.len()).map_err(|_| CtaiError::AuthenticationFailed)?;
    if vk_bytes.len() != 64 || sig_bytes.len() != params.sig_bytes {
        return Err(CtaiError::AuthenticationFailed);
    }

    let (pk_seed_s, pk_root_s) = vk_bytes.split_at(32);
    let pk_seed: [u8; N] = pk_seed_s
        .try_into()
        .map_err(|_| CtaiError::AuthenticationFailed)?;
    let pk_root: [u8; N] = pk_root_s
        .try_into()
        .map_err(|_| CtaiError::AuthenticationFailed)?;

    let (r_slice, mut cur) = sig_bytes.split_at(N);

    // 1. Recompute digest = H_msg(R, PK.seed, PK.root, 0x00 || u8(|ctx|) || ctx || msg)
    let mut digest = [0u8; 64];
    if let Some(d_slice) = digest.get_mut(..params.m) {
        let mut h = Shake256Hasher::new();
        h.update(r_slice);
        h.update(&pk_seed);
        h.update(&pk_root);
        h.update(&[0u8, ctx_len]);
        h.update(ctx);
        h.update(message);
        h.finalize_xof(d_slice);
    }
    let (md, mut idx_tree, mut idx_leaf) = split_digest(&digest, params);
    let fors_indices = base_2b_fors(md, params.k, params.a);

    // 2. Recover FORS public key from signature (4-way SIMD batched across FORS trees)
    let fors_tree_bytes = (params.a + 1) * N;
    let total_fors_bytes = params.k * fors_tree_bytes;
    let (fors_sig_all, ht_cur) = cur.split_at(total_fors_bytes);
    cur = ht_cur;

    let mut fors_roots = vec![[0u8; N]; params.k];
    let mut in96 = [[0u8; 96]; 4];
    let mut in128 = [[0u8; 128]; 4];
    let mut nodes4 = [[0u8; N]; 4];
    let mut nxt4 = [[0u8; N]; 4];

    let mut base_i = 0usize;
    while base_i + 4 <= params.k {
        let mut tidx = [0u32; 4];
        let mut tgt = [0u32; 4];
        for lane in 0..4usize {
            let ti = base_i + lane;
            let t_val = fors_indices.get(ti).copied().unwrap_or(0);
            if let (Some(ts), Some(gs)) = (tidx.get_mut(lane), tgt.get_mut(lane)) {
                *ts = ((ti as u32) << params.a) + t_val;
                *gs = t_val;
            }
            let off = ti * fors_tree_bytes;
            let sk: [u8; N] = fors_sig_all
                .get(off..off + N)
                .and_then(|s| s.try_into().ok())
                .ok_or(CtaiError::AuthenticationFailed)?;
            if let Some(buf) = in96.get_mut(lane) {
                fill_96(
                    buf,
                    &pk_seed,
                    &Adrs::fors_tree(idx_tree, idx_leaf, 0, tidx.get(lane).copied().unwrap_or(0)),
                    &sk,
                );
            }
        }
        let [i0, i1, i2, i3] = &in96;
        let [o0, o1, o2, o3] = &mut nodes4;
        shake256_32_x4(i0, i1, i2, i3, o0, o1, o2, o3);

        for j in 0..params.a {
            for lane in 0..4usize {
                let ti = base_i + lane;
                let off = ti * fors_tree_bytes + (j + 1) * N;
                let auth: [u8; N] = fors_sig_all
                    .get(off..off + N)
                    .and_then(|s| s.try_into().ok())
                    .ok_or(CtaiError::AuthenticationFailed)?;
                let cur_idx = tidx.get_mut(lane).ok_or(CtaiError::AuthenticationFailed)?;
                *cur_idx >>= 1;
                let adrs = Adrs::fors_tree(idx_tree, idx_leaf, (j + 1) as u32, *cur_idx);
                let cur_node = nodes4.get(lane).ok_or(CtaiError::AuthenticationFailed)?;
                let t_val = tgt.get(lane).copied().unwrap_or(0);
                if let Some(buf) = in128.get_mut(lane) {
                    if ((t_val >> j) & 1) == 0 {
                        fill_128(buf, &pk_seed, &adrs, cur_node, &auth);
                    } else {
                        fill_128(buf, &pk_seed, &adrs, &auth, cur_node);
                    }
                }
            }
            let [a0, a1, a2, a3] = &in128;
            let [n0, n1, n2, n3] = &mut nxt4;
            shake256_32_x4(a0, a1, a2, a3, n0, n1, n2, n3);
            nodes4 = nxt4;
        }
        if let Some(dst) = fors_roots.get_mut(base_i..base_i + 4) {
            dst.copy_from_slice(&nodes4);
        }
        base_i += 4;
    }

    for i in base_i..params.k {
        let target = fors_indices.get(i).copied().unwrap_or(0);
        let off = i * fors_tree_bytes;
        let sk: [u8; N] = fors_sig_all
            .get(off..off + N)
            .and_then(|s| s.try_into().ok())
            .ok_or(CtaiError::AuthenticationFailed)?;
        let mut tree_index = ((i as u32) << params.a) + target;
        let mut node = hash_96(
            &pk_seed,
            &Adrs::fors_tree(idx_tree, idx_leaf, 0, tree_index),
            &sk,
        );
        for j in 0..params.a {
            let a_off = off + (j + 1) * N;
            let auth: [u8; N] = fors_sig_all
                .get(a_off..a_off + N)
                .and_then(|s| s.try_into().ok())
                .ok_or(CtaiError::AuthenticationFailed)?;
            tree_index >>= 1;
            let adrs = Adrs::fors_tree(idx_tree, idx_leaf, (j + 1) as u32, tree_index);
            if ((target >> j) & 1) == 0 {
                node = hash_128(&pk_seed, &adrs, &node, &auth);
            } else {
                node = hash_128(&pk_seed, &adrs, &auth, &node);
            }
        }
        if let Some(dst) = fors_roots.get_mut(i) {
            *dst = node;
        }
    }

    let mut root = [0u8; N];
    {
        let mut h = Shake256Hasher::new();
        h.update(&pk_seed);
        h.update(&Adrs::fors_roots(idx_tree, idx_leaf).0);
        for r in &fors_roots {
            h.update(r);
        }
        h.finalize_xof(&mut root);
    }

    // 3. Walk hypertree layers 0..D with 4-way SIMD WOTS+ verification
    let leaf_mask = (1u64 << params.h_prime) - 1;
    for j in 0..params.d {
        let (wots_sig, rem) = cur.split_at(WOTS_SIG_BYTES);
        cur = rem;
        let mut node = wots_pk_from_sig_4x(&pk_seed, j as u32, idx_tree, idx_leaf, wots_sig, &root);

        let mut pos = idx_leaf;
        for h in 0..params.h_prime {
            let (auth_s, rem2) = cur.split_at(N);
            cur = rem2;
            let auth: [u8; N] = auth_s
                .try_into()
                .map_err(|_| CtaiError::AuthenticationFailed)?;
            let bit = pos & 1;
            pos >>= 1;
            let adrs = Adrs::hash_tree(j as u32, idx_tree, (h + 1) as u32, pos);
            if bit == 0 {
                node = hash_128(&pk_seed, &adrs, &node, &auth);
            } else {
                node = hash_128(&pk_seed, &adrs, &auth, &node);
            }
        }
        root = node;
        idx_leaf = (idx_tree & leaf_mask) as u32;
        idx_tree >>= params.h_prime;
    }

    if crate::ct_eq(&root, &pk_root) {
        Ok(())
    } else {
        Err(CtaiError::AuthenticationFailed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fast_slh_integrity_digest_binds_all_eight_slh_params_fields() {
        let seed = [0x3Au8; 96];
        let key = FastSlhSigningKey::from_seed(PARAMS_256F, &seed);
        let base = key.compute_integrity_digest();

        // Mutating each of the 8 SlhParams fields individually MUST alter the integrity digest.
        let mut mutated = FastSlhSigningKey::from_seed(PARAMS_256F, &seed);
        mutated.params.h ^= 1;
        assert_ne!(mutated.compute_integrity_digest(), base, "h must be hashed");

        mutated.params = PARAMS_256F;
        mutated.params.d ^= 1;
        assert_ne!(mutated.compute_integrity_digest(), base, "d must be hashed");

        mutated.params = PARAMS_256F;
        mutated.params.h_prime ^= 1;
        assert_ne!(
            mutated.compute_integrity_digest(),
            base,
            "h_prime must be hashed"
        );

        mutated.params = PARAMS_256F;
        mutated.params.k ^= 1;
        assert_ne!(mutated.compute_integrity_digest(), base, "k must be hashed");

        mutated.params = PARAMS_256F;
        mutated.params.a ^= 1;
        assert_ne!(mutated.compute_integrity_digest(), base, "a must be hashed");

        mutated.params = PARAMS_256F;
        mutated.params.m ^= 1;
        assert_ne!(mutated.compute_integrity_digest(), base, "m must be hashed");

        mutated.params = PARAMS_256F;
        mutated.params.md ^= 1;
        assert_ne!(
            mutated.compute_integrity_digest(),
            base,
            "md must be hashed"
        );

        mutated.params = PARAMS_256F;
        mutated.params.sig_bytes ^= 1;
        assert_ne!(
            mutated.compute_integrity_digest(),
            base,
            "sig_bytes must be hashed"
        );
    }
}
