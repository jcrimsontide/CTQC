//! Narrow runtime-dispatched SIMD acceleration kernels for `ctai-primitives`.
//!
//! All cryptographic protocol logic in `kem`, `sig`, `hash`, `drbg`, `keys`, `suite`, and
//! `transcript` remains `#![forbid(unsafe_code)]`. This module isolates ONLY the runtime
//! CPU-feature-checked `#[target_feature(enable = "avx2")]` boundaries so LLVM inlines
//! `libcrux-sha3` 4-way AVX2 intrinsics and 16-wide `u16` vector MAC kernels into YMM
//! registers without out-of-line call overhead.

use crate::hash::Shake256Hasher;

const FRODO_N: usize = 1344;
const FRODO_ROW_BYTES: usize = FRODO_N * 2; // 2,688 B == 16 * 168 B (exact SHAKE128 rate)
const FRODO_IN_BYTES: usize = 18; // u16le(row_idx) || seed_a[16]

/// Runtime AVX2 feature check (`false` whenever `portable-scalar` is active).
#[cfg(all(target_arch = "x86_64", not(feature = "portable-scalar")))]
#[inline]
fn has_avx2() -> bool {
    #[cfg(feature = "std")]
    {
        std::arch::is_x86_feature_detected!("avx2")
    }
    #[cfg(not(feature = "std"))]
    {
        cfg!(target_feature = "avx2")
    }
}

/// Fast single-block (`input.len() < 136`) `SHAKE256` returning 32 bytes via inline `keccak::f1600`.
#[inline]
pub(crate) fn shake256_single_block_32(input: &[u8]) -> [u8; 32] {
    debug_assert!(input.len() < 136);
    let mut block = [0u8; 136];
    if let Some(dst) = block.get_mut(..input.len()) {
        dst.copy_from_slice(input);
    }
    if let Some(delim) = block.get_mut(input.len()) {
        *delim = 0x1F;
    }
    block[135] |= 0x80;

    let mut state = [0u64; 25];
    let (chunks, _) = block.as_chunks::<8>();
    for (lane, chunk) in state.iter_mut().zip(chunks.iter()) {
        *lane = u64::from_le_bytes(*chunk);
    }
    keccak::Keccak::new().with_f1600(|f| f(&mut state));

    let mut out = [0u8; 32];
    let (out_chunks, _) = out.as_chunks_mut::<8>();
    for (dst, &lane) in out_chunks.iter_mut().zip(state.iter()) {
        *dst = lane.to_le_bytes();
    }
    out
}

#[cfg(all(target_arch = "x86_64", not(feature = "portable-scalar")))]
#[allow(unsafe_code, clippy::too_many_arguments)]
#[target_feature(enable = "avx2")]
unsafe fn shake256_32_x4_avx2(
    in0: &[u8],
    in1: &[u8],
    in2: &[u8],
    in3: &[u8],
    out0: &mut [u8; 32],
    out1: &mut [u8; 32],
    out2: &mut [u8; 32],
    out3: &mut [u8; 32],
) {
    libcrux_sha3::avx2::x4::shake256(in0, in1, in2, in3, out0, out1, out2, out3);
}

/// 4-way SIMD-batched `SHAKE256` (`out = 32 B`) over 4 equal-length inputs.
#[allow(clippy::too_many_arguments)]
#[inline]
pub(crate) fn shake256_32_x4(
    in0: &[u8],
    in1: &[u8],
    in2: &[u8],
    in3: &[u8],
    out0: &mut [u8; 32],
    out1: &mut [u8; 32],
    out2: &mut [u8; 32],
    out3: &mut [u8; 32],
) {
    #[cfg(all(target_arch = "x86_64", not(feature = "portable-scalar")))]
    if has_avx2() {
        // SAFETY: Runtime `has_avx2()` guarantees AVX2 ISA support on this CPU.
        #[allow(unsafe_code)]
        unsafe {
            shake256_32_x4_avx2(in0, in1, in2, in3, out0, out1, out2, out3);
        }
        return;
    }

    #[cfg(all(target_arch = "aarch64", not(feature = "portable-scalar")))]
    {
        libcrux_sha3::neon::x2::shake256(in0, in1, out0, out1);
        libcrux_sha3::neon::x2::shake256(in2, in3, out2, out3);
        return;
    }

    #[allow(unreachable_code)]
    if in0.len() < 136 && in1.len() < 136 && in2.len() < 136 && in3.len() < 136 {
        *out0 = shake256_single_block_32(in0);
        *out1 = shake256_single_block_32(in1);
        *out2 = shake256_single_block_32(in2);
        *out3 = shake256_single_block_32(in3);
    } else {
        for (inp, out) in [(in0, out0), (in1, out1), (in2, out2), (in3, out3)] {
            let mut h = Shake256Hasher::new();
            h.update(inp);
            h.finalize_xof(out);
        }
    }
}

#[cfg(all(target_arch = "x86_64", not(feature = "portable-scalar")))]
#[allow(unsafe_code, clippy::too_many_arguments)]
#[target_feature(enable = "avx2")]
unsafe fn shake128_x4_frodo_rows_avx2(
    in0: &[u8; FRODO_IN_BYTES],
    in1: &[u8; FRODO_IN_BYTES],
    in2: &[u8; FRODO_IN_BYTES],
    in3: &[u8; FRODO_IN_BYTES],
    b0: &mut [u8; FRODO_ROW_BYTES],
    b1: &mut [u8; FRODO_ROW_BYTES],
    b2: &mut [u8; FRODO_ROW_BYTES],
    b3: &mut [u8; FRODO_ROW_BYTES],
) {
    use libcrux_sha3::avx2::x4::incremental as sha3x4;

    let mut st = sha3x4::init();
    sha3x4::shake128_absorb_final(&mut st, in0, in1, in2, in3);
    let (h0, t0) = b0.split_at_mut(840);
    let (h1, t1) = b1.split_at_mut(840);
    let (h2, t2) = b2.split_at_mut(840);
    let (h3, t3) = b3.split_at_mut(840);
    sha3x4::shake128_squeeze_first_five_blocks(&mut st, h0, h1, h2, h3);
    for (((c0, c1), c2), c3) in t0
        .as_chunks_mut::<168>()
        .0
        .iter_mut()
        .zip(t1.as_chunks_mut::<168>().0.iter_mut())
        .zip(t2.as_chunks_mut::<168>().0.iter_mut())
        .zip(t3.as_chunks_mut::<168>().0.iter_mut())
    {
        sha3x4::shake128_squeeze_next_block(&mut st, c0, c1, c2, c3);
    }
}

/// Scalar `SHAKE128` generating one exact `2,688 B` (`16 * 168 B`) FrodoKEM-1344 row via `keccak::f1600`.
#[inline]
fn shake128_scalar_frodo_row(inp: &[u8; FRODO_IN_BYTES], out: &mut [u8; FRODO_ROW_BYTES]) {
    let mut block = [0u8; 168];
    let (head, tail) = block.split_at_mut(FRODO_IN_BYTES);
    head.copy_from_slice(inp);
    if let Some(first) = tail.first_mut() {
        *first = 0x1F;
    }
    if let Some(last) = tail.last_mut() {
        *last |= 0x80;
    }

    let mut state = [0u64; 25];
    let (chunks, _) = block.as_chunks::<8>();
    for (lane, chunk) in state.iter_mut().zip(chunks.iter()) {
        *lane = u64::from_le_bytes(*chunk);
    }
    let (out_blocks, _) = out.as_chunks_mut::<168>();
    for dst_blk in out_blocks {
        keccak::Keccak::new().with_f1600(|f| f(&mut state));
        let (dst_words, _) = dst_blk.as_chunks_mut::<8>();
        for (dw, &lane) in dst_words.iter_mut().zip(state.iter()) {
            *dw = lane.to_le_bytes();
        }
    }
}

/// Generates 4 consecutive `2,688 B` `SHAKE128` streams for FrodoKEM-1344 matrix $A$.
#[allow(clippy::too_many_arguments)]
#[inline]
pub(crate) fn shake128_x4_frodo_rows(
    in0: &[u8; FRODO_IN_BYTES],
    in1: &[u8; FRODO_IN_BYTES],
    in2: &[u8; FRODO_IN_BYTES],
    in3: &[u8; FRODO_IN_BYTES],
    b0: &mut [u8; FRODO_ROW_BYTES],
    b1: &mut [u8; FRODO_ROW_BYTES],
    b2: &mut [u8; FRODO_ROW_BYTES],
    b3: &mut [u8; FRODO_ROW_BYTES],
) {
    #[cfg(all(target_arch = "x86_64", not(feature = "portable-scalar")))]
    if has_avx2() {
        // SAFETY: Runtime `has_avx2()` guarantees AVX2 ISA support on this CPU.
        #[allow(unsafe_code)]
        unsafe {
            shake128_x4_frodo_rows_avx2(in0, in1, in2, in3, b0, b1, b2, b3);
        }
        return;
    }

    #[cfg(all(target_arch = "aarch64", not(feature = "portable-scalar")))]
    {
        use libcrux_sha3::neon::x2::incremental as sha3x2;
        let mut st_a = sha3x2::init();
        sha3x2::shake128_absorb_final(&mut st_a, in0, in1);
        let (h0, t0) = b0.split_at_mut(840);
        let (h1, t1) = b1.split_at_mut(840);
        sha3x2::shake128_squeeze_first_five_blocks(&mut st_a, h0, h1);
        for (c0, c1) in t0
            .as_chunks_mut::<168>()
            .0
            .iter_mut()
            .zip(t1.as_chunks_mut::<168>().0.iter_mut())
        {
            sha3x2::shake128_squeeze_next_block(&mut st_a, c0, c1);
        }

        let mut st_b = sha3x2::init();
        sha3x2::shake128_absorb_final(&mut st_b, in2, in3);
        let (h2, t2) = b2.split_at_mut(840);
        let (h3, t3) = b3.split_at_mut(840);
        sha3x2::shake128_squeeze_first_five_blocks(&mut st_b, h2, h3);
        for (c2, c3) in t2
            .as_chunks_mut::<168>()
            .0
            .iter_mut()
            .zip(t3.as_chunks_mut::<168>().0.iter_mut())
        {
            sha3x2::shake128_squeeze_next_block(&mut st_b, c2, c3);
        }
        return;
    }

    #[allow(unreachable_code)]
    {
        shake128_scalar_frodo_row(in0, b0);
        shake128_scalar_frodo_row(in1, b1);
        shake128_scalar_frodo_row(in2, b2);
        shake128_scalar_frodo_row(in3, b3);
    }
}

#[cfg(all(target_arch = "x86_64", not(feature = "portable-scalar")))]
#[allow(unsafe_code)]
#[target_feature(enable = "avx2")]
unsafe fn frodo_dot_u16_1344_avx2(a: &[u16; FRODO_N], b: &[u16; FRODO_N]) -> u16 {
    let (a16, _) = a.as_chunks::<16>();
    let (b16, _) = b.as_chunks::<16>();
    let mut acc = [0u16; 16];
    for (xa, xb) in a16.iter().zip(b16.iter()) {
        for ((d, &x), &y) in acc.iter_mut().zip(xa.iter()).zip(xb.iter()) {
            *d = d.wrapping_add(x.wrapping_mul(y));
        }
    }
    let mut sum = 0u16;
    for v in acc {
        sum = sum.wrapping_add(v);
    }
    sum
}

/// Auto-vectorized `1344`-element `u16` dot product (`mod 2^16`) with AVX2 dispatch on `x86_64`.
#[inline]
pub(crate) fn frodo_dot_u16_1344(a: &[u16; FRODO_N], b: &[u16; FRODO_N]) -> u16 {
    #[cfg(all(target_arch = "x86_64", not(feature = "portable-scalar")))]
    if has_avx2() {
        // SAFETY: Runtime `has_avx2()` guarantees AVX2 ISA support on this CPU.
        #[allow(unsafe_code)]
        return unsafe { frodo_dot_u16_1344_avx2(a, b) };
    }

    let (a4, _) = a.as_chunks::<4>();
    let (b4, _) = b.as_chunks::<4>();
    let mut acc0 = 0u16;
    let mut acc1 = 0u16;
    let mut acc2 = 0u16;
    let mut acc3 = 0u16;
    for (&[x0, x1, x2, x3], &[y0, y1, y2, y3]) in a4.iter().zip(b4.iter()) {
        acc0 = acc0.wrapping_add(x0.wrapping_mul(y0));
        acc1 = acc1.wrapping_add(x1.wrapping_mul(y1));
        acc2 = acc2.wrapping_add(x2.wrapping_mul(y2));
        acc3 = acc3.wrapping_add(x3.wrapping_mul(y3));
    }
    acc0.wrapping_add(acc1)
        .wrapping_add(acc2)
        .wrapping_add(acc3)
}

#[cfg(all(target_arch = "x86_64", not(feature = "portable-scalar")))]
#[allow(unsafe_code)]
#[target_feature(enable = "avx2")]
unsafe fn frodo_accum_4_rows_avx2(
    sp_rows: &[[u16; FRODO_N]],
    bp_rows: &mut [[u16; FRODO_N]],
    k: usize,
    a0: &[u16; FRODO_N],
    a1: &[u16; FRODO_N],
    a2: &[u16; FRODO_N],
    a3: &[u16; FRODO_N],
) {
    for (sp_row, bp_row) in sp_rows.iter().zip(bp_rows.iter_mut()) {
        let s0 = sp_row.get(k).copied().unwrap_or(0);
        let s1 = sp_row.get(k + 1).copied().unwrap_or(0);
        let s2 = sp_row.get(k + 2).copied().unwrap_or(0);
        let s3 = sp_row.get(k + 3).copied().unwrap_or(0);
        for (dst, (((&x0, &x1), &x2), &x3)) in bp_row
            .iter_mut()
            .zip(a0.iter().zip(a1.iter()).zip(a2.iter()).zip(a3.iter()))
        {
            *dst = dst
                .wrapping_add(s0.wrapping_mul(x0))
                .wrapping_add(s1.wrapping_mul(x1))
                .wrapping_add(s2.wrapping_mul(x2))
                .wrapping_add(s3.wrapping_mul(x3));
        }
    }
}

/// 4-row cache-tiled `bp += sp * A` accumulation (`mod 2^16`) with AVX2 dispatch on `x86_64`.
#[inline]
pub(crate) fn frodo_accum_4_rows(
    sp_rows: &[[u16; FRODO_N]],
    bp_rows: &mut [[u16; FRODO_N]],
    k: usize,
    a0: &[u16; FRODO_N],
    a1: &[u16; FRODO_N],
    a2: &[u16; FRODO_N],
    a3: &[u16; FRODO_N],
) {
    #[cfg(all(target_arch = "x86_64", not(feature = "portable-scalar")))]
    if has_avx2() {
        // SAFETY: Runtime `has_avx2()` guarantees AVX2 ISA support on this CPU.
        #[allow(unsafe_code)]
        unsafe {
            frodo_accum_4_rows_avx2(sp_rows, bp_rows, k, a0, a1, a2, a3);
        }
        return;
    }

    for (sp_row, bp_row) in sp_rows.iter().zip(bp_rows.iter_mut()) {
        let s0 = sp_row.get(k).copied().unwrap_or(0);
        let s1 = sp_row.get(k + 1).copied().unwrap_or(0);
        let s2 = sp_row.get(k + 2).copied().unwrap_or(0);
        let s3 = sp_row.get(k + 3).copied().unwrap_or(0);
        for (dst, (((&x0, &x1), &x2), &x3)) in bp_row
            .iter_mut()
            .zip(a0.iter().zip(a1.iter()).zip(a2.iter()).zip(a3.iter()))
        {
            *dst = dst
                .wrapping_add(s0.wrapping_mul(x0))
                .wrapping_add(s1.wrapping_mul(x1))
                .wrapping_add(s2.wrapping_mul(x2))
                .wrapping_add(s3.wrapping_mul(x3));
        }
    }
}

// ---------------------------------------------------------------------------
// Register-resident RFC 10032 AEGIS-256 AES-NI fast path (`x86_64`)
// ---------------------------------------------------------------------------

#[cfg(all(target_arch = "x86_64", not(feature = "portable-scalar")))]
#[inline]
fn has_aesni() -> bool {
    #[cfg(feature = "std")]
    {
        std::arch::is_x86_feature_detected!("aes")
    }
    #[cfg(not(feature = "std"))]
    {
        cfg!(target_feature = "aes")
    }
}

#[cfg(all(target_arch = "x86_64", not(feature = "portable-scalar")))]
#[allow(unsafe_code)]
mod aegis256_aesni {
    use core::arch::x86_64::{
        __m128i, _mm_aesenc_si128, _mm_and_si128, _mm_loadu_si128, _mm_storeu_si128, _mm_xor_si128,
    };
    use zeroize::Zeroize;

    const C0: [u8; 16] = [
        0x00, 0x01, 0x01, 0x02, 0x03, 0x05, 0x08, 0x0d, 0x15, 0x22, 0x37, 0x59, 0x90, 0xe9, 0x79,
        0x62,
    ];
    const C1: [u8; 16] = [
        0xdb, 0x3d, 0x18, 0x55, 0x6d, 0xc2, 0x2f, 0xf1, 0x20, 0x11, 0x31, 0x42, 0x73, 0xb5, 0x28,
        0xdd,
    ];

    #[inline(always)]
    unsafe fn load16(bytes: &[u8; 16]) -> __m128i {
        // SAFETY: `bytes` is a 16-byte array; `_mm_loadu_si128` allows unaligned loads.
        unsafe { _mm_loadu_si128(bytes.as_ptr().cast::<__m128i>()) }
    }

    #[inline(always)]
    unsafe fn store16(bytes: &mut [u8; 16], v: __m128i) {
        // SAFETY: `bytes` is a writable 16-byte array; `_mm_storeu_si128` allows unaligned stores.
        unsafe { _mm_storeu_si128(bytes.as_mut_ptr().cast::<__m128i>(), v) };
    }

    #[inline]
    #[target_feature(enable = "aes")]
    unsafe fn update(s: &mut [__m128i; 6], m: __m128i) {
        let tmp = s[5];
        s[5] = _mm_aesenc_si128(s[4], s[5]);
        s[4] = _mm_aesenc_si128(s[3], s[4]);
        s[3] = _mm_aesenc_si128(s[2], s[3]);
        s[2] = _mm_aesenc_si128(s[1], s[2]);
        s[1] = _mm_aesenc_si128(s[0], s[1]);
        s[0] = _mm_aesenc_si128(tmp, _mm_xor_si128(s[0], m));
    }

    #[inline]
    #[target_feature(enable = "aes")]
    unsafe fn init_state(key: &[u8; 32], nonce: &[u8; 32]) -> [__m128i; 6] {
        // SAFETY: `key` and `nonce` are 32-byte arrays; offsets 0 and 16 are valid 16-byte reads.
        let k0 = unsafe { _mm_loadu_si128(key.as_ptr().cast::<__m128i>()) };
        let k1 = unsafe { _mm_loadu_si128(key.as_ptr().add(16).cast::<__m128i>()) };
        let n0 = unsafe { _mm_loadu_si128(nonce.as_ptr().cast::<__m128i>()) };
        let n1 = unsafe { _mm_loadu_si128(nonce.as_ptr().add(16).cast::<__m128i>()) };
        let c0 = unsafe { load16(&C0) };
        let c1 = unsafe { load16(&C1) };

        let k0n0 = _mm_xor_si128(k0, n0);
        let k1n1 = _mm_xor_si128(k1, n1);
        let mut s = [
            k0n0,
            k1n1,
            c1,
            c0,
            _mm_xor_si128(k0, c0),
            _mm_xor_si128(k1, c1),
        ];
        for _ in 0..4 {
            // SAFETY: CPU AES-NI support verified by caller.
            unsafe {
                update(&mut s, k0);
                update(&mut s, k1);
                update(&mut s, k0n0);
                update(&mut s, k1n1);
            }
        }
        s
    }

    #[inline]
    #[target_feature(enable = "aes")]
    unsafe fn absorb_ad(s: &mut [__m128i; 6], ad_parts: &[&[u8]]) -> u64 {
        let mut total_bytes = 0u64;
        let mut partial = [0u8; 16];
        let mut pos = 0usize;

        for &part in ad_parts {
            total_bytes = total_bytes.saturating_add(part.len() as u64);
            let mut rem = part;
            if pos != 0 {
                let take = (16 - pos).min(rem.len());
                let (h, t) = rem.split_at(take);
                if let Some(slot) = partial.get_mut(pos..pos + take) {
                    slot.copy_from_slice(h);
                }
                pos += take;
                rem = t;
                if pos == 16 {
                    // SAFETY: `partial` is 16 bytes; AES-NI verified by caller.
                    unsafe { update(s, load16(&partial)) };
                    pos = 0;
                }
            }
            let (full, tail) = rem.as_chunks::<16>();
            for blk in full {
                // SAFETY: `blk` is 16 bytes; AES-NI verified by caller.
                unsafe { update(s, load16(blk)) };
            }
            if !tail.is_empty() {
                partial = [0u8; 16];
                if let Some(slot) = partial.get_mut(..tail.len()) {
                    slot.copy_from_slice(tail);
                }
                pos = tail.len();
            }
        }
        if pos != 0 {
            if let Some(z) = partial.get_mut(pos..) {
                z.fill(0);
            }
            // SAFETY: `partial` is 16 bytes; AES-NI verified by caller.
            unsafe { update(s, load16(&partial)) };
        }
        total_bytes
    }

    #[inline]
    #[target_feature(enable = "aes")]
    unsafe fn finalize(
        s: &mut [__m128i; 6],
        ad_len_bytes: u64,
        msg_len_bytes: u64,
    ) -> ([u8; 16], [u8; 32]) {
        let mut len_blk = [0u8; 16];
        let (lo, hi) = len_blk.split_at_mut(8);
        lo.copy_from_slice(&ad_len_bytes.wrapping_mul(8).to_le_bytes());
        hi.copy_from_slice(&msg_len_bytes.wrapping_mul(8).to_le_bytes());
        // SAFETY: `len_blk` is 16 bytes; AES-NI verified by caller.
        let t = _mm_xor_si128(s[3], unsafe { load16(&len_blk) });
        for _ in 0..7 {
            unsafe { update(s, t) };
        }
        let t0 = _mm_xor_si128(_mm_xor_si128(s[0], s[1]), s[2]);
        let t1 = _mm_xor_si128(_mm_xor_si128(s[3], s[4]), s[5]);
        let mut tag128 = [0u8; 16];
        let mut t0_bytes = [0u8; 16];
        let mut t1_bytes = [0u8; 16];
        // SAFETY: All destination arrays are 16 bytes.
        unsafe {
            store16(&mut tag128, _mm_xor_si128(t0, t1));
            store16(&mut t0_bytes, t0);
            store16(&mut t1_bytes, t1);
        }
        let mut tag256 = [0u8; 32];
        let (a, b) = tag256.split_at_mut(16);
        a.copy_from_slice(&t0_bytes);
        b.copy_from_slice(&t1_bytes);
        t0_bytes.zeroize();
        t1_bytes.zeroize();
        (tag128, tag256)
    }

    #[target_feature(enable = "aes")]
    pub(super) unsafe fn encrypt_in_place(
        key: &[u8; 32],
        nonce: &[u8; 32],
        ad_parts: &[&[u8]],
        buffer: &mut [u8],
    ) -> ([u8; 16], [u8; 32]) {
        // SAFETY: AES-NI runtime feature check guaranteed by caller.
        let mut s = unsafe { init_state(key, nonce) };
        let ad_bytes = unsafe { absorb_ad(&mut s, ad_parts) };
        let msg_bytes = buffer.len() as u64;

        let (full, tail) = buffer.as_chunks_mut::<16>();
        for blk in full {
            let z = _mm_xor_si128(
                _mm_xor_si128(s[1], s[4]),
                _mm_xor_si128(s[5], _mm_and_si128(s[2], s[3])),
            );
            let xi = unsafe { load16(blk) };
            unsafe { update(&mut s, xi) };
            unsafe { store16(blk, _mm_xor_si128(xi, z)) };
        }
        if !tail.is_empty() {
            let z = _mm_xor_si128(
                _mm_xor_si128(s[1], s[4]),
                _mm_xor_si128(s[5], _mm_and_si128(s[2], s[3])),
            );
            let mut z_bytes = [0u8; 16];
            let mut xi_bytes = [0u8; 16];
            unsafe { store16(&mut z_bytes, z) };
            if let Some(slot) = xi_bytes.get_mut(..tail.len()) {
                slot.copy_from_slice(tail);
            }
            let xi = unsafe { load16(&xi_bytes) };
            unsafe { update(&mut s, xi) };
            for (dst, &zb) in tail.iter_mut().zip(z_bytes.iter()) {
                *dst ^= zb;
            }
            z_bytes.zeroize();
            xi_bytes.zeroize();
        }
        unsafe { finalize(&mut s, ad_bytes, msg_bytes) }
    }

    #[target_feature(enable = "aes")]
    pub(super) unsafe fn decrypt_in_place(
        key: &[u8; 32],
        nonce: &[u8; 32],
        ad_parts: &[&[u8]],
        buffer: &mut [u8],
    ) -> ([u8; 16], [u8; 32]) {
        // SAFETY: AES-NI runtime feature check guaranteed by caller.
        let mut s = unsafe { init_state(key, nonce) };
        let ad_bytes = unsafe { absorb_ad(&mut s, ad_parts) };
        let msg_bytes = buffer.len() as u64;

        let (full, tail) = buffer.as_chunks_mut::<16>();
        for blk in full {
            let z = _mm_xor_si128(
                _mm_xor_si128(s[1], s[4]),
                _mm_xor_si128(s[5], _mm_and_si128(s[2], s[3])),
            );
            let ci = unsafe { load16(blk) };
            let xi = _mm_xor_si128(ci, z);
            unsafe { update(&mut s, xi) };
            unsafe { store16(blk, xi) };
        }
        if !tail.is_empty() {
            let z = _mm_xor_si128(
                _mm_xor_si128(s[1], s[4]),
                _mm_xor_si128(s[5], _mm_and_si128(s[2], s[3])),
            );
            let mut z_bytes = [0u8; 16];
            let mut xi_bytes = [0u8; 16];
            unsafe { store16(&mut z_bytes, z) };
            for ((dst, &zb), x_slot) in tail.iter_mut().zip(z_bytes.iter()).zip(xi_bytes.iter_mut())
            {
                let p = *dst ^ zb;
                *dst = p;
                *x_slot = p;
            }
            let xi = unsafe { load16(&xi_bytes) };
            unsafe { update(&mut s, xi) };
            z_bytes.zeroize();
            xi_bytes.zeroize();
        }
        unsafe { finalize(&mut s, ad_bytes, msg_bytes) }
    }
}

/// Hardware-accelerated register-resident RFC 10032 `AEGIS-256` encryption (`x86_64` AES-NI).
///
/// Returns `None` on targets without runtime AES-NI or when `portable-scalar` is enabled,
/// signaling the caller to use the portable `aes::hazmat::cipher_round_par` fallback.
#[inline]
pub fn aegis256_encrypt_hw(
    key: &[u8; 32],
    nonce: &[u8; 32],
    ad_parts: &[&[u8]],
    buffer: &mut [u8],
) -> Option<([u8; 16], [u8; 32])> {
    #[cfg(all(target_arch = "x86_64", not(feature = "portable-scalar")))]
    if has_aesni() {
        // SAFETY: `has_aesni()` guarantees AES-NI ISA support on this CPU.
        #[allow(unsafe_code)]
        return Some(unsafe { aegis256_aesni::encrypt_in_place(key, nonce, ad_parts, buffer) });
    }
    let _ = (key, nonce, ad_parts, buffer);
    None
}

/// Hardware-accelerated register-resident RFC 10032 `AEGIS-256` decryption (`x86_64` AES-NI).
///
/// Returns `None` on targets without runtime AES-NI or when `portable-scalar` is enabled.
#[inline]
pub fn aegis256_decrypt_hw(
    key: &[u8; 32],
    nonce: &[u8; 32],
    ad_parts: &[&[u8]],
    buffer: &mut [u8],
) -> Option<([u8; 16], [u8; 32])> {
    #[cfg(all(target_arch = "x86_64", not(feature = "portable-scalar")))]
    if has_aesni() {
        // SAFETY: `has_aesni()` guarantees AES-NI ISA support on this CPU.
        #[allow(unsafe_code)]
        return Some(unsafe { aegis256_aesni::decrypt_in_place(key, nonce, ad_parts, buffer) });
    }
    let _ = (key, nonce, ad_parts, buffer);
    None
}
