//! Stable C ABI edge crate for CTQC (`ctai-ffi`).
//!
//! Exports the C99/C++17 ABI declared in `bindings/c/ctai.h` as a `cdylib`, `staticlib`, and
//! `rlib`. All `unsafe` pointer dereferencing and raw allocation reconstruction is isolated to
//! the FFI boundary functions in this module; cryptographic dispatch and policy checks live in
//! `#[forbid(unsafe_code)]` Rust code.

mod dispatch;
mod keys;
mod stream;
mod types;

pub use dispatch::MAX_BATCH_AGGREGATE_BYTES;
pub use types::{
    CTAI_CTX_SCHEMA_CUSTOM, CTAI_CTX_SCHEMA_STANDARD_OBJECT_V1, CTAI_CTX_SCHEMA_STANDARD_RPC_V1,
    CTAI_DEFAULT_ATOMIC_STREAM_MAX_BYTES, CTAI_ENV_MERKLE_BATCH_SIGNED, CTAI_ENV_MULTI_RECIP,
    CTAI_ENV_SEEKABLE_ARCHIVE, CTAI_ENV_SESSION_CHANNEL, CTAI_ENV_SIGNED, CTAI_ENV_SINGLE_RECIP,
    CTAI_ENV_STREAM_CHUNK, CTAI_ERR_AUTHENTICATION_FAILED, CTAI_ERR_BUFFER_TOO_SMALL,
    CTAI_ERR_ENTROPY_FAILURE, CTAI_ERR_FAULT_DETECTED, CTAI_ERR_INTERNAL_PANIC,
    CTAI_ERR_INVALID_ARGUMENT, CTAI_ERR_INVALID_KEY_LENGTH, CTAI_ERR_KEY_EPOCH_EXPIRED,
    CTAI_ERR_MALFORMED_HEADER, CTAI_ERR_NULL_POINTER, CTAI_ERR_POLICY_VIOLATION,
    CTAI_ERR_STREAM_STATE_VIOLATION, CTAI_FLAG_ATTACHED_SIG, CTAI_FLAG_DETACHED_SIG,
    CTAI_MAX_MERKLE_AGGREGATE_BYTES, CTAI_MAX_MERKLE_BATCH_LEAVES, CTAI_OK,
    CTAI_POLICY_CNSA2_STRICT_OPT_IN, CTAI_POLICY_INTEROP_XWING, CTAI_POLICY_PRODUCTION_V1_ANY,
    CTAI_POLICY_PRODUCTION_V1_COMPACT, CTAI_POLICY_PRODUCTION_V1_SOVEREIGN,
    CTAI_POLICY_SOVEREIGN_BALANCED_NON_MRAE, CTAI_POLICY_SOVEREIGN_MAX,
    CTAI_POLICY_SOVEREIGN_MAX_NON_LATTICE, CTAI_POLICY_SOVEREIGN_STREAM_HFT,
    CTAI_RECIPIENT_ANONYMOUS, CTAI_RECIPIENT_ROUTING_HINT, CTAI_SEED_BYTES,
    CTAI_SESSION_KEY_PHASE_MAX, CTAI_SESSION_KEY_PHASE_MIN, CTAI_SUITE_CNSA2_STRICT,
    CTAI_SUITE_DEFAULT, CTAI_SUITE_INTEROP_XWING, CTAI_SUITE_SOVEREIGN_BALANCED,
    CTAI_SUITE_SOVEREIGN_MAX_FRODO, CTAI_SUITE_SOVEREIGN_MAX_HQC,
    CTAI_SUITE_SOVEREIGN_STREAM_AEGIS, CTAI_SUITE_SOVEREIGN_TURBO_MRAE,
    CTAI_SUITE_SOVEREIGN_TURBO_SW_MRAE, CtaiAtomicStreamOpener, CtaiBuffer, CtaiByteSlice,
    CtaiContextEntry, CtaiExpandedKemKey, CtaiHeaderInfo, CtaiMerkleBatch, CtaiMerkleVerifiedRoot,
    CtaiPolicy, CtaiPreparedSigKey, CtaiSessionChannel, CtaiSessionPending,
    CtaiSessionPendingRekey, CtaiStreamOpener, CtaiStreamSealer,
};

#[allow(unsafe_code)]
mod boundary {
    use core::ffi::{CStr, c_char};
    use core::ptr;
    use std::panic::{self, AssertUnwindSafe};

    use ctai_envelope::MAX_RECIPIENTS;
    use ctai_primitives::MinimumPolicy;
    use zeroize::Zeroizing;

    use crate::dispatch::{
        MerkleBatchState, MerkleVerifiedRootState, SessionChannelState, SessionPendingRekeyState,
        SessionPendingState, dispatch_kem_keygen, dispatch_merkle_sign_batch_prepared,
        dispatch_merkle_verify_header, dispatch_multi_open, dispatch_multi_open_expanded,
        dispatch_multi_seal, dispatch_multi_seal_prepared, dispatch_open,
        dispatch_open_authenticated_object_expanded,
        dispatch_open_authenticated_object_expanded_with_receipt, dispatch_open_batch_expanded,
        dispatch_open_expanded, dispatch_seal, dispatch_seal_authenticated_object_prepared,
        dispatch_seal_prepared, dispatch_session_accept_expanded, dispatch_session_initiate,
        dispatch_sig_keygen, dispatch_sign, dispatch_sign_prepared, dispatch_stream_opener_new,
        dispatch_stream_sealer_new, dispatch_verify, dispatch_verify_batch,
        dispatch_verify_fault_hardened, dispatch_verify_ste_receipt, encode_canonical_context_impl,
        inspect_header_impl, is_known_suite,
    };
    use crate::keys::{ExpandedKemState, PreparedSigState};
    use crate::stream::{AtomicStreamOpenerState, OpenerState, SealerState};
    use crate::types::{
        CTAI_ERR_AUTHENTICATION_FAILED, CTAI_ERR_BUFFER_TOO_SMALL, CTAI_ERR_ENTROPY_FAILURE,
        CTAI_ERR_FAULT_DETECTED, CTAI_ERR_INTERNAL_PANIC, CTAI_ERR_INVALID_ARGUMENT,
        CTAI_ERR_INVALID_KEY_LENGTH, CTAI_ERR_KEY_EPOCH_EXPIRED, CTAI_ERR_MALFORMED_HEADER,
        CTAI_ERR_NULL_POINTER, CTAI_ERR_POLICY_VIOLATION, CTAI_ERR_STREAM_STATE_VIOLATION,
        CTAI_MAX_MERKLE_AGGREGATE_BYTES, CTAI_MAX_MERKLE_BATCH_LEAVES, CTAI_OK, CTAI_SEED_BYTES,
        CtaiAtomicStreamOpener, CtaiBuffer, CtaiByteSlice, CtaiContextEntry, CtaiExpandedKemKey,
        CtaiHeaderInfo, CtaiMerkleBatch, CtaiMerkleVerifiedRoot, CtaiPolicy, CtaiPreparedSigKey,
        CtaiSessionChannel, CtaiSessionPending, CtaiSessionPendingRekey, CtaiStreamOpener,
        CtaiStreamSealer, parse_policy, parse_recipient_mode, zeroize_full_vec,
    };

    const MAX_BATCH_COUNT: usize = 65_536;

    const VERSION_BYTES: &[u8] = concat!(env!("CARGO_PKG_VERSION"), "\0").as_bytes();
    const VERSION_CSTR: &CStr = match CStr::from_bytes_with_nul(VERSION_BYTES) {
        Ok(cstr) => cstr,
        Err(_) => c"",
    };

    fn run_ffi_i32<F: FnOnce() -> Result<(), i32>>(f: F) -> i32 {
        match panic::catch_unwind(AssertUnwindSafe(f)) {
            Ok(Ok(())) => CTAI_OK,
            Ok(Err(code)) => code,
            Err(_) => CTAI_ERR_INTERNAL_PANIC,
        }
    }

    unsafe fn init_out_buffer(out: *mut CtaiBuffer) -> Result<(), i32> {
        let _ = checked_range(out, 1)?;
        // SAFETY: `out` is validated non-null, aligned, and non-wrapping.
        unsafe {
            *out = CtaiBuffer::empty();
        }
        Ok(())
    }

    unsafe fn init_out_ptr<T>(out: *mut *mut T) -> Result<(), i32> {
        let _ = checked_range(out, 1)?;
        // SAFETY: `out` is validated non-null, aligned, and non-wrapping.
        unsafe {
            *out = ptr::null_mut();
        }
        Ok(())
    }

    unsafe fn read_policy(policy: *const CtaiPolicy) -> Result<MinimumPolicy, i32> {
        if policy.is_null() {
            return Err(CTAI_ERR_NULL_POINTER);
        }
        if !policy.is_aligned()
            || (policy as usize)
                .checked_add(core::mem::size_of::<CtaiPolicy>())
                .is_none()
        {
            return Err(CTAI_ERR_INVALID_ARGUMENT);
        }
        // SAFETY: `policy` is validated non-null, aligned, and non-wrapping.
        parse_policy(unsafe { &*policy })
    }

    unsafe fn read_seed_64(seed_ptr: *const u8) -> Result<Zeroizing<[u8; CTAI_SEED_BYTES]>, i32> {
        if seed_ptr.is_null() {
            return Err(CTAI_ERR_NULL_POINTER);
        }
        let mut seed = Zeroizing::new([0u8; CTAI_SEED_BYTES]);
        // SAFETY: Caller guarantees `seed_ptr` is valid for reading `CTAI_SEED_BYTES` (64) bytes.
        unsafe {
            ptr::copy_nonoverlapping(seed_ptr, seed.as_mut_ptr(), CTAI_SEED_BYTES);
        }
        Ok(seed)
    }

    unsafe fn read_opt_seed_64(seed_ptr: *const u8) -> Option<Zeroizing<[u8; CTAI_SEED_BYTES]>> {
        if seed_ptr.is_null() {
            return None;
        }
        let mut seed = Zeroizing::new([0u8; CTAI_SEED_BYTES]);
        // SAFETY: Caller guarantees non-null `seed_ptr` is valid for reading 64 bytes.
        unsafe {
            ptr::copy_nonoverlapping(seed_ptr, seed.as_mut_ptr(), CTAI_SEED_BYTES);
        }
        Some(seed)
    }

    unsafe fn read_bytes<'a>(ptr: *const u8, len: usize) -> Result<&'a [u8], i32> {
        if ptr.is_null() {
            if len == 0 {
                Ok(&[])
            } else {
                Err(CTAI_ERR_NULL_POINTER)
            }
        } else if len == 0 {
            Ok(&[])
        } else if len > isize::MAX as usize || (ptr as usize).checked_add(len).is_none() {
            Err(CTAI_ERR_INVALID_ARGUMENT)
        } else {
            // SAFETY: `ptr` is non-null, does not wrap the address space, and caller guarantees `len` readable bytes for `'a`.
            Ok(unsafe { core::slice::from_raw_parts(ptr, len) })
        }
    }

    unsafe fn read_required_bytes<'a>(ptr: *const u8, len: usize) -> Result<&'a [u8], i32> {
        if ptr.is_null() {
            return Err(CTAI_ERR_NULL_POINTER);
        }
        // SAFETY: `ptr` is non-null; length bounds validated in `read_bytes`.
        unsafe { read_bytes(ptr, len) }
    }

    unsafe fn read_opt_bytes<'a>(ptr: *const u8, len: usize) -> Result<Option<&'a [u8]>, i32> {
        if ptr.is_null() {
            if len == 0 {
                Ok(None)
            } else {
                Err(CTAI_ERR_NULL_POINTER)
            }
        } else {
            // SAFETY: Delegated pointer/length contract to `read_bytes`.
            Ok(Some(unsafe { read_bytes(ptr, len) }?))
        }
    }

    /// Returns a static NUL-terminated library version string (e.g. `"0.2.0-alpha.1"`).
    #[unsafe(no_mangle)]
    pub extern "C" fn ctai_version() -> *const c_char {
        match panic::catch_unwind(AssertUnwindSafe(|| VERSION_CSTR.as_ptr())) {
            Ok(p) => p,
            Err(_) => c"".as_ptr(),
        }
    }

    /// Returns a static NUL-terminated human-readable description of a status code.
    #[unsafe(no_mangle)]
    pub extern "C" fn ctai_status_message(status: i32) -> *const c_char {
        let res = panic::catch_unwind(AssertUnwindSafe(|| {
            match status {
                CTAI_OK => c"ok",
                CTAI_ERR_AUTHENTICATION_FAILED => c"authentication failed",
                CTAI_ERR_POLICY_VIOLATION => c"policy violation",
                CTAI_ERR_KEY_EPOCH_EXPIRED => c"key epoch expired",
                CTAI_ERR_MALFORMED_HEADER => c"malformed header",
                CTAI_ERR_INVALID_KEY_LENGTH => c"invalid key length",
                CTAI_ERR_STREAM_STATE_VIOLATION => c"stream state violation",
                CTAI_ERR_ENTROPY_FAILURE => c"entropy failure",
                CTAI_ERR_FAULT_DETECTED => c"computational fault detected",
                CTAI_ERR_NULL_POINTER => c"null pointer argument",
                CTAI_ERR_INVALID_ARGUMENT => c"invalid argument",
                CTAI_ERR_INTERNAL_PANIC => c"internal panic caught at FFI boundary",
                CTAI_ERR_BUFFER_TOO_SMALL => c"output buffer too small",
                _ => c"unknown status code",
            }
            .as_ptr()
        }));
        match res {
            Ok(p) => p,
            Err(_) => c"".as_ptr(),
        }
    }

    /// Cryptographically zeroizes `[0..buf->cap]` and frees `buf->ptr`.
    ///
    /// Resets `buf` to `{ NULL, 0, 0 }`. Safe to call on `NULL` or already-freed buffers.
    ///
    /// # Safety
    /// If `buf` is non-null, it must point to a valid aligned `CtaiBuffer` whose non-null `ptr`
    /// (with `cap > 0`) was allocated by `ctai-ffi` and has not yet been freed.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn ctai_buffer_free(buf: *mut CtaiBuffer) {
        let _ = panic::catch_unwind(AssertUnwindSafe(|| {
            if buf.is_null() {
                return;
            }
            // SAFETY: Caller guarantees `buf` is a valid aligned pointer to `CtaiBuffer`.
            let b = unsafe { &mut *buf };
            let ptr = b.ptr;
            let len = b.len;
            let cap = b.cap;
            b.ptr = ptr::null_mut();
            b.len = 0;
            b.cap = 0;
            if !ptr.is_null() && cap > 0 && len <= cap {
                // SAFETY: `(ptr, len, cap)` came from `Vec::into_raw_parts` in `CtaiBuffer::from_vec`.
                let mut vec = unsafe { Vec::from_raw_parts(ptr, len, cap) };
                zeroize_full_vec(&mut vec);
            }
        }));
    }

    /// Generates a fresh 64-byte KEM private seed (from OS entropy via `CtaiDrbg`)
    /// and derives its canonical wire `EncapsulationKey` bound to `key_epoch`.
    ///
    /// # Safety
    /// `out_sk_seed` must point to 64 writable bytes and `out_ek` must point to a writable `CtaiBuffer`.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn ctai_kem_keygen(
        suite_id: u16,
        key_epoch: u32,
        out_sk_seed: *mut u8,
        out_ek: *mut CtaiBuffer,
    ) -> i32 {
        run_ffi_i32(|| {
            if !out_sk_seed.is_null() {
                // SAFETY: Caller guarantees `out_sk_seed` is writable for 64 bytes.
                unsafe {
                    ptr::write_bytes(out_sk_seed, 0, CTAI_SEED_BYTES);
                }
            }
            // SAFETY: `init_out_buffer` validates non-null before writing.
            unsafe { init_out_buffer(out_ek) }?;
            if out_sk_seed.is_null() {
                return Err(CTAI_ERR_NULL_POINTER);
            }
            let (seed, ek_bytes) = dispatch_kem_keygen(suite_id, key_epoch)?;
            // SAFETY: Both output pointers were validated non-null above.
            unsafe {
                ptr::copy_nonoverlapping(seed.as_ptr(), out_sk_seed, CTAI_SEED_BYTES);
                *out_ek = CtaiBuffer::from_vec(ek_bytes);
            }
            Ok(())
        })
    }

    /// Generates a fresh 64-byte signing private seed (from OS entropy via `CtaiDrbg`)
    /// and derives its canonical wire `VerifyingKey` bound to `key_epoch`.
    ///
    /// # Safety
    /// `out_sk_seed` must point to 64 writable bytes and `out_vk` must point to a writable `CtaiBuffer`.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn ctai_sig_keygen(
        suite_id: u16,
        key_epoch: u32,
        out_sk_seed: *mut u8,
        out_vk: *mut CtaiBuffer,
    ) -> i32 {
        run_ffi_i32(|| {
            if !out_sk_seed.is_null() {
                // SAFETY: Caller guarantees `out_sk_seed` is writable for 64 bytes.
                unsafe {
                    ptr::write_bytes(out_sk_seed, 0, CTAI_SEED_BYTES);
                }
            }
            // SAFETY: `init_out_buffer` validates non-null before writing.
            unsafe { init_out_buffer(out_vk) }?;
            if out_sk_seed.is_null() {
                return Err(CTAI_ERR_NULL_POINTER);
            }
            let (seed, vk_bytes) = dispatch_sig_keygen(suite_id, key_epoch)?;
            // SAFETY: Both output pointers were validated non-null above.
            unsafe {
                ptr::copy_nonoverlapping(seed.as_ptr(), out_sk_seed, CTAI_SEED_BYTES);
                *out_vk = CtaiBuffer::from_vec(vk_bytes);
            }
            Ok(())
        })
    }

    /// Seals a `0x01 = SingleRecip` envelope with optional inner `StE` sender signature.
    ///
    /// # Safety
    /// Pointer arguments must satisfy the null/length contract in `bindings/c/ctai.h`.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn ctai_seal(
        suite_id: u16,
        policy: *const CtaiPolicy,
        recipient_ek: *const u8,
        recipient_ek_len: usize,
        sender_sk_seed_opt: *const u8,
        sender_epoch: u32,
        plaintext: *const u8,
        plaintext_len: usize,
        aad: *const u8,
        aad_len: usize,
        out_envelope: *mut CtaiBuffer,
    ) -> i32 {
        run_ffi_i32(|| {
            // SAFETY: All pointer reads validate non-null and length bounds first.
            unsafe {
                init_out_buffer(out_envelope)?;
                let pol = read_policy(policy)?;
                if !is_known_suite(suite_id) {
                    return Err(CTAI_ERR_INVALID_ARGUMENT);
                }
                let ek = read_required_bytes(recipient_ek, recipient_ek_len)?;
                let sender_seed = read_opt_seed_64(sender_sk_seed_opt);
                let pt = read_bytes(plaintext, plaintext_len)?;
                let aad_bytes = read_bytes(aad, aad_len)?;
                let env = dispatch_seal(
                    suite_id,
                    &pol,
                    ek,
                    sender_seed.as_ref(),
                    sender_epoch,
                    pt,
                    aad_bytes,
                )?;
                *out_envelope = CtaiBuffer::from_vec(env);
            }
            Ok(())
        })
    }

    /// Opens and authenticates a `0x01 = SingleRecip` envelope.
    ///
    /// # Safety
    /// Pointer arguments must satisfy the null/length contract in `bindings/c/ctai.h`.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn ctai_open(
        suite_id: u16,
        policy: *const CtaiPolicy,
        recipient_sk_seed: *const u8,
        recipient_epoch: u32,
        expected_sender_vk_opt: *const u8,
        expected_sender_vk_len: usize,
        envelope: *const u8,
        envelope_len: usize,
        aad: *const u8,
        aad_len: usize,
        out_plaintext: *mut CtaiBuffer,
    ) -> i32 {
        run_ffi_i32(|| {
            // SAFETY: All pointer reads validate non-null and length bounds first.
            unsafe {
                init_out_buffer(out_plaintext)?;
                let pol = read_policy(policy)?;
                if !is_known_suite(suite_id) {
                    return Err(CTAI_ERR_INVALID_ARGUMENT);
                }
                let recip_seed = read_seed_64(recipient_sk_seed)?;
                let sender_vk = read_opt_bytes(expected_sender_vk_opt, expected_sender_vk_len)?;
                let env = read_bytes(envelope, envelope_len)?;
                let aad_bytes = read_bytes(aad, aad_len)?;
                let mut pt = dispatch_open(
                    suite_id,
                    &pol,
                    &recip_seed,
                    recipient_epoch,
                    sender_vk,
                    env,
                    aad_bytes,
                )?;
                let vec = core::mem::take(&mut *pt);
                *out_plaintext = CtaiBuffer::from_vec(vec);
            }
            Ok(())
        })
    }

    /// Seals a `0x02 = MultiRecip` broadcast envelope (`RoutingHint` or `Anonymous`).
    ///
    /// # Safety
    /// Pointer arguments must satisfy the null/length contract in `bindings/c/ctai.h`.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn ctai_multi_seal(
        suite_id: u16,
        policy: *const CtaiPolicy,
        recipient_eks: *const CtaiByteSlice,
        recipient_count: usize,
        recipient_mode: u32,
        sender_sk_seed_opt: *const u8,
        sender_epoch: u32,
        plaintext: *const u8,
        plaintext_len: usize,
        aad: *const u8,
        aad_len: usize,
        out_envelope: *mut CtaiBuffer,
    ) -> i32 {
        run_ffi_i32(|| {
            // SAFETY: All pointer reads validate non-null and length bounds first.
            unsafe {
                init_out_buffer(out_envelope)?;
                let pol = read_policy(policy)?;
                if !is_known_suite(suite_id) {
                    return Err(CTAI_ERR_INVALID_ARGUMENT);
                }
                let mode = parse_recipient_mode(recipient_mode)?;
                if recipient_eks.is_null() {
                    return Err(CTAI_ERR_NULL_POINTER);
                }
                let raw_slices: &[CtaiByteSlice] = if recipient_count == 0 {
                    &[]
                } else if recipient_count > MAX_RECIPIENTS {
                    return Err(CTAI_ERR_MALFORMED_HEADER);
                } else {
                    core::slice::from_raw_parts(recipient_eks, recipient_count)
                };
                let mut ek_slices: Vec<&[u8]> = Vec::with_capacity(raw_slices.len());
                for item in raw_slices {
                    ek_slices.push(read_required_bytes(item.ptr, item.len)?);
                }
                let sender_seed = read_opt_seed_64(sender_sk_seed_opt);
                let pt = read_bytes(plaintext, plaintext_len)?;
                let aad_bytes = read_bytes(aad, aad_len)?;
                let env = dispatch_multi_seal(
                    suite_id,
                    &pol,
                    &ek_slices,
                    mode,
                    sender_seed.as_ref(),
                    sender_epoch,
                    pt,
                    aad_bytes,
                )?;
                *out_envelope = CtaiBuffer::from_vec(env);
            }
            Ok(())
        })
    }

    /// Opens and authenticates a `0x02 = MultiRecip` broadcast envelope.
    ///
    /// # Safety
    /// Pointer arguments must satisfy the null/length contract in `bindings/c/ctai.h`.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn ctai_multi_open(
        suite_id: u16,
        policy: *const CtaiPolicy,
        recipient_sk_seed: *const u8,
        recipient_epoch: u32,
        expected_sender_vk_opt: *const u8,
        expected_sender_vk_len: usize,
        envelope: *const u8,
        envelope_len: usize,
        aad: *const u8,
        aad_len: usize,
        out_plaintext: *mut CtaiBuffer,
    ) -> i32 {
        run_ffi_i32(|| {
            // SAFETY: All pointer reads validate non-null and length bounds first.
            unsafe {
                init_out_buffer(out_plaintext)?;
                let pol = read_policy(policy)?;
                if !is_known_suite(suite_id) {
                    return Err(CTAI_ERR_INVALID_ARGUMENT);
                }
                let recip_seed = read_seed_64(recipient_sk_seed)?;
                let sender_vk = read_opt_bytes(expected_sender_vk_opt, expected_sender_vk_len)?;
                let env = read_bytes(envelope, envelope_len)?;
                let aad_bytes = read_bytes(aad, aad_len)?;
                let mut pt = dispatch_multi_open(
                    suite_id,
                    &pol,
                    &recip_seed,
                    recipient_epoch,
                    sender_vk,
                    env,
                    aad_bytes,
                )?;
                let vec = core::mem::take(&mut *pt);
                *out_plaintext = CtaiBuffer::from_vec(vec);
            }
            Ok(())
        })
    }

    /// Creates a `0x03 = Signed` attached (`detached == 0`) or detached (`detached != 0`) envelope.
    ///
    /// # Safety
    /// Pointer arguments must satisfy the null/length contract in `bindings/c/ctai.h`.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn ctai_sign(
        suite_id: u16,
        policy: *const CtaiPolicy,
        sender_sk_seed: *const u8,
        sender_epoch: u32,
        message: *const u8,
        message_len: usize,
        aad: *const u8,
        aad_len: usize,
        detached: u8,
        out_envelope: *mut CtaiBuffer,
    ) -> i32 {
        run_ffi_i32(|| {
            // SAFETY: All pointer reads validate non-null and length bounds first.
            unsafe {
                init_out_buffer(out_envelope)?;
                let pol = read_policy(policy)?;
                if !is_known_suite(suite_id) {
                    return Err(CTAI_ERR_INVALID_ARGUMENT);
                }
                let sender_seed = read_seed_64(sender_sk_seed)?;
                let msg = read_bytes(message, message_len)?;
                let aad_bytes = read_bytes(aad, aad_len)?;
                let env = dispatch_sign(
                    suite_id,
                    &pol,
                    &sender_seed,
                    sender_epoch,
                    msg,
                    aad_bytes,
                    detached != 0,
                )?;
                *out_envelope = CtaiBuffer::from_vec(env);
            }
            Ok(())
        })
    }

    /// Verifies an attached or detached `0x03 = Signed` envelope.
    ///
    /// # Safety
    /// Pointer arguments must satisfy the null/length contract in `bindings/c/ctai.h`.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn ctai_verify(
        suite_id: u16,
        policy: *const CtaiPolicy,
        sender_vk: *const u8,
        sender_vk_len: usize,
        envelope: *const u8,
        envelope_len: usize,
        detached_msg_opt: *const u8,
        detached_msg_len: usize,
        aad: *const u8,
        aad_len: usize,
        out_message_opt: *mut CtaiBuffer,
    ) -> i32 {
        run_ffi_i32(|| {
            if !out_message_opt.is_null() {
                // SAFETY: Caller guarantees non-null `out_message_opt` is writable `CtaiBuffer`.
                unsafe {
                    *out_message_opt = CtaiBuffer::empty();
                }
            }
            // SAFETY: All pointer reads validate non-null and length bounds first.
            unsafe {
                let pol = read_policy(policy)?;
                if !is_known_suite(suite_id) {
                    return Err(CTAI_ERR_INVALID_ARGUMENT);
                }
                let vk = read_required_bytes(sender_vk, sender_vk_len)?;
                let env = read_bytes(envelope, envelope_len)?;
                let detached_opt = read_opt_bytes(detached_msg_opt, detached_msg_len)?;
                let aad_bytes = read_bytes(aad, aad_len)?;
                let msg = dispatch_verify(suite_id, &pol, vk, env, detached_opt, aad_bytes)?;
                if !out_message_opt.is_null() {
                    *out_message_opt = CtaiBuffer::from_vec(msg);
                }
            }
            Ok(())
        })
    }

    /// Initializes a stateful `0x04 = StreamChunk` sealer handle.
    ///
    /// # Safety
    /// `out_sealer` must be non-null; returned handle must be freed via `ctai_stream_sealer_free`.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn ctai_stream_sealer_new(
        suite_id: u16,
        policy: *const CtaiPolicy,
        recipient_ek: *const u8,
        recipient_ek_len: usize,
        aad: *const u8,
        aad_len: usize,
        out_sealer: *mut *mut CtaiStreamSealer,
    ) -> i32 {
        run_ffi_i32(|| {
            // SAFETY: All pointer reads validate non-null and length bounds first.
            unsafe {
                init_out_ptr(out_sealer)?;
                let pol = read_policy(policy)?;
                if !is_known_suite(suite_id) {
                    return Err(CTAI_ERR_INVALID_ARGUMENT);
                }
                let ek = read_required_bytes(recipient_ek, recipient_ek_len)?;
                let aad_bytes = read_bytes(aad, aad_len)?;
                let state = dispatch_stream_sealer_new(suite_id, &pol, ek, aad_bytes)?;
                *out_sealer = Box::into_raw(Box::new(state)).cast::<CtaiStreamSealer>();
            }
            Ok(())
        })
    }

    /// Seals the next sequential chunk (`<= 16 MiB`) on an active `CtaiStreamSealer`.
    ///
    /// # Safety
    /// `sealer` must be an active handle from `ctai_stream_sealer_new` and `out_chunk` must be non-null.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn ctai_stream_sealer_seal_chunk(
        sealer: *mut CtaiStreamSealer,
        plaintext: *const u8,
        plaintext_len: usize,
        is_final: u8,
        out_chunk: *mut CtaiBuffer,
    ) -> i32 {
        run_ffi_i32(|| {
            // SAFETY: Output, handle, and input ranges are validated for alignment and disjointness first.
            unsafe {
                let out_rng = checked_range(out_chunk, 1)?;
                let sealer_rng = opt_checked_range(sealer.cast::<SealerState>(), 1)?;
                let pt_rng = opt_checked_range(plaintext, plaintext_len)?;
                check_ranges_disjoint(&[out_rng], &[sealer_rng, pt_rng])?;
                check_ranges_disjoint(&[sealer_rng], &[pt_rng])?;

                *out_chunk = CtaiBuffer::empty();
                if sealer.is_null() {
                    return Err(CTAI_ERR_NULL_POINTER);
                }
                let pt = read_bytes(plaintext, plaintext_len)?;
                let state = &mut *sealer.cast::<SealerState>();
                let chunk = state.seal_chunk(pt, is_final != 0)?;
                *out_chunk = CtaiBuffer::from_vec(chunk);
            }
            Ok(())
        })
    }

    /// Zeroizes internal stream key/DRBG state and frees a `CtaiStreamSealer` handle.
    ///
    /// # Safety
    /// `sealer` must be `NULL` or a handle returned by `ctai_stream_sealer_new` not yet freed.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn ctai_stream_sealer_free(sealer: *mut CtaiStreamSealer) {
        let _ = panic::catch_unwind(AssertUnwindSafe(|| {
            if !sealer.is_null() {
                // SAFETY: `sealer` originated from `Box::into_raw(Box::new(SealerState))`.
                unsafe {
                    drop(Box::from_raw(sealer.cast::<SealerState>()));
                }
            }
        }));
    }

    /// Initializes a stateful `0x04 = StreamChunk` opener handle.
    ///
    /// # Safety
    /// `out_opener` must be non-null; returned handle must be freed via `ctai_stream_opener_free`.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn ctai_stream_opener_new(
        suite_id: u16,
        policy: *const CtaiPolicy,
        recipient_sk_seed: *const u8,
        recipient_epoch: u32,
        aad: *const u8,
        aad_len: usize,
        out_opener: *mut *mut CtaiStreamOpener,
    ) -> i32 {
        run_ffi_i32(|| {
            // SAFETY: All pointer reads validate non-null and length bounds first.
            unsafe {
                init_out_ptr(out_opener)?;
                let pol = read_policy(policy)?;
                if !is_known_suite(suite_id) {
                    return Err(CTAI_ERR_INVALID_ARGUMENT);
                }
                let recip_seed = read_seed_64(recipient_sk_seed)?;
                let aad_bytes = read_bytes(aad, aad_len)?;
                let state = dispatch_stream_opener_new(
                    suite_id,
                    &pol,
                    recip_seed,
                    recipient_epoch,
                    aad_bytes.to_vec(),
                )?;
                *out_opener = Box::into_raw(Box::new(state)).cast::<CtaiStreamOpener>();
            }
            Ok(())
        })
    }

    /// Authenticates and decrypts the next sequential chunk on an active `CtaiStreamOpener`.
    ///
    /// # Safety
    /// `opener` must be an active handle from `ctai_stream_opener_new` and `out_plaintext` non-null.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn ctai_stream_opener_open_chunk(
        opener: *mut CtaiStreamOpener,
        chunk: *const u8,
        chunk_len: usize,
        out_plaintext: *mut CtaiBuffer,
    ) -> i32 {
        run_ffi_i32(|| {
            // SAFETY: Output, handle, and input ranges are validated for alignment and disjointness first.
            unsafe {
                let out_rng = checked_range(out_plaintext, 1)?;
                let opener_rng = opt_checked_range(opener.cast::<OpenerState>(), 1)?;
                let chunk_rng = opt_checked_range(chunk, chunk_len)?;
                check_ranges_disjoint(&[out_rng], &[opener_rng, chunk_rng])?;
                check_ranges_disjoint(&[opener_rng], &[chunk_rng])?;

                *out_plaintext = CtaiBuffer::empty();
                if opener.is_null() {
                    return Err(CTAI_ERR_NULL_POINTER);
                }
                let chunk_bytes = read_bytes(chunk, chunk_len)?;
                let state = &mut *opener.cast::<OpenerState>();
                let mut pt = state.open_chunk(chunk_bytes)?;
                let vec = core::mem::take(&mut *pt);
                *out_plaintext = CtaiBuffer::from_vec(vec);
            }
            Ok(())
        })
    }

    /// Confirms that a terminal `is_final == 1` chunk was authenticated on `opener`.
    ///
    /// Note: callers MUST still call `ctai_stream_opener_free(opener)` afterwards to release the handle.
    ///
    /// # Safety
    /// `opener` must be a valid handle returned by `ctai_stream_opener_new` not yet freed.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn ctai_stream_opener_finish(opener: *mut CtaiStreamOpener) -> i32 {
        run_ffi_i32(|| {
            let _ = checked_range(opener.cast::<OpenerState>(), 1)?;
            // SAFETY: `opener` is validated non-null, aligned, and non-wrapping.
            let state = unsafe { &mut *opener.cast::<OpenerState>() };
            state.finish()
        })
    }

    /// Zeroizes internal stream key/seed state and frees a `CtaiStreamOpener` handle.
    ///
    /// # Safety
    /// `opener` must be `NULL` or a handle returned by `ctai_stream_opener_new` not yet freed.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn ctai_stream_opener_free(opener: *mut CtaiStreamOpener) {
        let _ = panic::catch_unwind(AssertUnwindSafe(|| {
            if !opener.is_null() {
                // SAFETY: `opener` originated from `Box::into_raw(Box::new(OpenerState))`.
                unsafe {
                    drop(Box::from_raw(opener.cast::<OpenerState>()));
                }
            }
        }));
    }

    /// Parses cleartext `CTAI-PQ-ENV v1` header metadata without authenticating payload bytes.
    ///
    /// # Safety
    /// `out_info` must be non-null; `envelope` must satisfy the null/length contract in `ctai.h`.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn ctai_inspect_header(
        envelope: *const u8,
        envelope_len: usize,
        out_info: *mut CtaiHeaderInfo,
    ) -> i32 {
        run_ffi_i32(|| {
            let out_rng = checked_range(out_info, 1)?;
            let env_rng = opt_checked_range(envelope, envelope_len)?;
            check_ranges_disjoint(&[out_rng], &[env_rng])?;
            // SAFETY: `out_info` is validated non-null, aligned, and disjoint from `envelope`.
            unsafe {
                *out_info = CtaiHeaderInfo::zeroed();
            }
            // SAFETY: `envelope` slice validated via `read_bytes`.
            let bytes = unsafe { read_bytes(envelope, envelope_len)? };
            let info = inspect_header_impl(bytes)?;
            // SAFETY: `out_info` was validated non-null and aligned above.
            unsafe {
                *out_info = info;
            }
            Ok(())
        })
    }

    unsafe fn read_mut_bytes<'a>(ptr: *mut u8, len: usize) -> Result<&'a mut [u8], i32> {
        if ptr.is_null() {
            if len == 0 {
                Ok(&mut [])
            } else {
                Err(CTAI_ERR_NULL_POINTER)
            }
        } else if len == 0 {
            Ok(&mut [])
        } else if len > isize::MAX as usize || (ptr as usize).checked_add(len).is_none() {
            Err(CTAI_ERR_INVALID_ARGUMENT)
        } else {
            // SAFETY: `ptr` is non-null, does not wrap the address space, and caller guarantees `len` writable bytes for `'a`.
            Ok(unsafe { core::slice::from_raw_parts_mut(ptr, len) })
        }
    }

    fn ranges_overlap(a_start: usize, a_len: usize, b_start: usize, b_len: usize) -> bool {
        if a_len == 0 || b_len == 0 {
            return false;
        }
        let Some(a_end) = a_start.checked_add(a_len) else {
            return true;
        };
        let Some(b_end) = b_start.checked_add(b_len) else {
            return true;
        };
        a_start < b_end && b_start < a_end
    }

    fn checked_range<T>(ptr: *const T, count: usize) -> Result<(usize, usize), i32> {
        if count == 0 {
            return Ok((ptr as usize, 0));
        }
        if ptr.is_null() {
            return Err(CTAI_ERR_NULL_POINTER);
        }
        let Some(byte_len) = count.checked_mul(core::mem::size_of::<T>()) else {
            return Err(CTAI_ERR_INVALID_ARGUMENT);
        };
        if byte_len > isize::MAX as usize {
            return Err(CTAI_ERR_INVALID_ARGUMENT);
        }
        let start = ptr as usize;
        if start.checked_add(byte_len).is_none() || !ptr.is_aligned() {
            return Err(CTAI_ERR_INVALID_ARGUMENT);
        }
        Ok((start, byte_len))
    }

    fn check_disjoint_from_outputs(
        ptr: *const u8,
        len: usize,
        outputs: &[(usize, usize)],
    ) -> Result<(), i32> {
        if len == 0 {
            return Ok(());
        }
        let (start, byte_len) = checked_range(ptr, len)?;
        for &(out_start, out_len) in outputs {
            if ranges_overlap(start, byte_len, out_start, out_len) {
                return Err(CTAI_ERR_INVALID_ARGUMENT);
            }
        }
        Ok(())
    }

    fn check_into_disjoint(
        in_ptr: *const u8,
        in_len: usize,
        out_ptr: *mut u8,
        out_cap: usize,
        out_len_slot: *mut usize,
    ) -> Result<(), i32> {
        if in_len > 0 && in_ptr.is_null() {
            return Err(CTAI_ERR_NULL_POINTER);
        }
        if out_cap > 0 && out_ptr.is_null() {
            return Err(CTAI_ERR_NULL_POINTER);
        }
        let len_size = core::mem::size_of::<usize>();
        if (out_len_slot as usize).checked_add(len_size).is_none()
            || ranges_overlap(in_ptr as usize, in_len, out_ptr as usize, out_cap)
            || ranges_overlap(in_ptr as usize, in_len, out_len_slot as usize, len_size)
            || ranges_overlap(out_ptr as usize, out_cap, out_len_slot as usize, len_size)
        {
            return Err(CTAI_ERR_INVALID_ARGUMENT);
        }
        Ok(())
    }

    /// Expands a 64-byte KEM private seed once into a reusable, thread-safe `CtaiExpandedKemKey`.
    ///
    /// # Safety
    /// `sk_seed` must be readable for 64 bytes; `out_key` must be writable and later freed via `ctai_kem_key_free`.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn ctai_kem_key_expand(
        suite_id: u16,
        sk_seed: *const u8,
        key_epoch: u32,
        out_key: *mut *mut CtaiExpandedKemKey,
    ) -> i32 {
        run_ffi_i32(|| {
            // SAFETY: Pointers are validated non-null before reads/writes.
            unsafe {
                init_out_ptr(out_key)?;
                let seed = read_seed_64(sk_seed)?;
                let state = ExpandedKemState::new(suite_id, &seed, key_epoch, false)?;
                *out_key = Box::into_raw(Box::new(state)).cast::<CtaiExpandedKemKey>();
            }
            Ok(())
        })
    }

    /// Expands a 64-byte KEM private seed into a reusable `CtaiExpandedKemKey` with optional
    /// pre-expanded public Matrix A (`3.45 MiB` for `0x0102` FrodoKEM-1344-SHAKE).
    ///
    /// # Safety
    /// `sk_seed` must be readable for 64 bytes; `out_key` must be writable and later freed via `ctai_kem_key_free`.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn ctai_kem_key_expand_cached_matrix_a(
        suite_id: u16,
        sk_seed: *const u8,
        key_epoch: u32,
        out_key: *mut *mut CtaiExpandedKemKey,
    ) -> i32 {
        run_ffi_i32(|| {
            // SAFETY: Pointers are validated non-null before reads/writes.
            unsafe {
                init_out_ptr(out_key)?;
                let seed = read_seed_64(sk_seed)?;
                let state = ExpandedKemState::new(suite_id, &seed, key_epoch, true)?;
                *out_key = Box::into_raw(Box::new(state)).cast::<CtaiExpandedKemKey>();
            }
            Ok(())
        })
    }

    /// Zeroizes and frees a `CtaiExpandedKemKey` handle. Safe on `NULL`.
    ///
    /// # Safety
    /// `key` must be `NULL` or a handle returned by `ctai_kem_key_expand*` not yet freed.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn ctai_kem_key_free(key: *mut CtaiExpandedKemKey) {
        let _ = panic::catch_unwind(AssertUnwindSafe(|| {
            if !key.is_null() {
                // SAFETY: `key` originated from `Box::into_raw(Box::new(ExpandedKemState))`.
                unsafe {
                    drop(Box::from_raw(key.cast::<ExpandedKemState>()));
                }
            }
        }));
    }

    /// Expands a 64-byte signing private seed once into a reusable `CtaiPreparedSigKey`
    /// (precomputing ML-DSA key material and SLH-DSA top-tree caches).
    ///
    /// # Safety
    /// `sk_seed` must be readable for 64 bytes; `out_key` must be writable and later freed via `ctai_sig_key_free`.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn ctai_sig_key_prepare(
        suite_id: u16,
        sk_seed: *const u8,
        key_epoch: u32,
        out_key: *mut *mut CtaiPreparedSigKey,
    ) -> i32 {
        run_ffi_i32(|| {
            // SAFETY: Pointers are validated non-null before reads/writes.
            unsafe {
                init_out_ptr(out_key)?;
                let seed = read_seed_64(sk_seed)?;
                let state = PreparedSigState::new(suite_id, &seed, key_epoch)?;
                *out_key = Box::into_raw(Box::new(state)).cast::<CtaiPreparedSigKey>();
            }
            Ok(())
        })
    }

    /// Zeroizes and frees a `CtaiPreparedSigKey` handle. Safe on `NULL`.
    ///
    /// # Safety
    /// `key` must be `NULL` or a handle returned by `ctai_sig_key_prepare` not yet freed.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn ctai_sig_key_free(key: *mut CtaiPreparedSigKey) {
        let _ = panic::catch_unwind(AssertUnwindSafe(|| {
            if !key.is_null() {
                // SAFETY: `key` originated from `Box::into_raw(Box::new(PreparedSigState))`.
                unsafe {
                    drop(Box::from_raw(key.cast::<PreparedSigState>()));
                }
            }
        }));
    }

    /// Opens a `0x01 = SingleRecip` envelope using a cached `CtaiExpandedKemKey`.
    ///
    /// # Safety
    /// `recipient_key` must be a live handle; remaining pointers follow the contract in `ctai.h`.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn ctai_open_expanded(
        recipient_key: *const CtaiExpandedKemKey,
        policy: *const CtaiPolicy,
        expected_sender_vk_opt: *const u8,
        expected_sender_vk_len: usize,
        envelope: *const u8,
        envelope_len: usize,
        aad: *const u8,
        aad_len: usize,
        out_plaintext: *mut CtaiBuffer,
    ) -> i32 {
        run_ffi_i32(|| {
            // SAFETY: All pointers are validated non-null before dereference.
            unsafe {
                init_out_buffer(out_plaintext)?;
                if recipient_key.is_null() {
                    return Err(CTAI_ERR_NULL_POINTER);
                }
                let pol = read_policy(policy)?;
                let exp_vk = read_opt_bytes(expected_sender_vk_opt, expected_sender_vk_len)?;
                let env = read_bytes(envelope, envelope_len)?;
                let aad_bytes = read_bytes(aad, aad_len)?;
                let key = &*recipient_key.cast::<ExpandedKemState>();
                let mut pt = dispatch_open_expanded(key, &pol, exp_vk, env, aad_bytes)?;
                let vec = core::mem::take(&mut *pt);
                *out_plaintext = CtaiBuffer::from_vec(vec);
            }
            Ok(())
        })
    }

    /// Opens a `0x02 = MultiRecip` envelope using a cached `CtaiExpandedKemKey`.
    ///
    /// # Safety
    /// `recipient_key` must be a live handle; remaining pointers follow the contract in `ctai.h`.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn ctai_multi_open_expanded(
        recipient_key: *const CtaiExpandedKemKey,
        policy: *const CtaiPolicy,
        expected_sender_vk_opt: *const u8,
        expected_sender_vk_len: usize,
        envelope: *const u8,
        envelope_len: usize,
        aad: *const u8,
        aad_len: usize,
        out_plaintext: *mut CtaiBuffer,
    ) -> i32 {
        run_ffi_i32(|| {
            // SAFETY: All pointers are validated non-null before dereference.
            unsafe {
                init_out_buffer(out_plaintext)?;
                if recipient_key.is_null() {
                    return Err(CTAI_ERR_NULL_POINTER);
                }
                let pol = read_policy(policy)?;
                let exp_vk = read_opt_bytes(expected_sender_vk_opt, expected_sender_vk_len)?;
                let env = read_bytes(envelope, envelope_len)?;
                let aad_bytes = read_bytes(aad, aad_len)?;
                let key = &*recipient_key.cast::<ExpandedKemState>();
                let mut pt = dispatch_multi_open_expanded(key, &pol, exp_vk, env, aad_bytes)?;
                let vec = core::mem::take(&mut *pt);
                *out_plaintext = CtaiBuffer::from_vec(vec);
            }
            Ok(())
        })
    }

    /// Initializes a `0x04 = StreamChunk` opener handle backed by a cached `CtaiExpandedKemKey`.
    ///
    /// Retains an internal reference-counted handle so `recipient_key` may safely be freed while
    /// the returned `CtaiStreamOpener` remains active.
    ///
    /// # Safety
    /// `recipient_key` must be a live handle and `out_opener` must be non-null.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn ctai_stream_opener_new_expanded(
        recipient_key: *const CtaiExpandedKemKey,
        policy: *const CtaiPolicy,
        aad: *const u8,
        aad_len: usize,
        out_opener: *mut *mut CtaiStreamOpener,
    ) -> i32 {
        run_ffi_i32(|| {
            // SAFETY: All pointers are validated non-null before dereference.
            unsafe {
                init_out_ptr(out_opener)?;
                if recipient_key.is_null() {
                    return Err(CTAI_ERR_NULL_POINTER);
                }
                let pol = read_policy(policy)?;
                let aad_bytes = read_bytes(aad, aad_len)?;
                let key = &*recipient_key.cast::<ExpandedKemState>();
                let state = OpenerState::new_expanded(key, aad_bytes.to_vec(), pol)?;
                *out_opener = Box::into_raw(Box::new(state)).cast::<CtaiStreamOpener>();
            }
            Ok(())
        })
    }

    /// Seals a `0x01 = SingleRecip` signed (`StE`) envelope using a cached `CtaiPreparedSigKey`.
    ///
    /// # Safety
    /// `sender_key` must be a live handle; remaining pointers follow the contract in `ctai.h`.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn ctai_seal_prepared(
        sender_key: *const CtaiPreparedSigKey,
        policy: *const CtaiPolicy,
        recipient_ek: *const u8,
        recipient_ek_len: usize,
        plaintext: *const u8,
        plaintext_len: usize,
        aad: *const u8,
        aad_len: usize,
        out_envelope: *mut CtaiBuffer,
    ) -> i32 {
        run_ffi_i32(|| {
            // SAFETY: All pointers are validated non-null before dereference.
            unsafe {
                init_out_buffer(out_envelope)?;
                if sender_key.is_null() {
                    return Err(CTAI_ERR_NULL_POINTER);
                }
                let pol = read_policy(policy)?;
                let ek = read_required_bytes(recipient_ek, recipient_ek_len)?;
                let pt = read_bytes(plaintext, plaintext_len)?;
                let aad_bytes = read_bytes(aad, aad_len)?;
                let key = &*sender_key.cast::<PreparedSigState>();
                let env = dispatch_seal_prepared(key, &pol, ek, pt, aad_bytes)?;
                *out_envelope = CtaiBuffer::from_vec(env);
            }
            Ok(())
        })
    }

    /// Seals a `0x02 = MultiRecip` signed (`StE`) envelope using a cached `CtaiPreparedSigKey`.
    ///
    /// # Safety
    /// `sender_key` must be a live handle; remaining pointers follow the contract in `ctai.h`.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn ctai_multi_seal_prepared(
        sender_key: *const CtaiPreparedSigKey,
        policy: *const CtaiPolicy,
        recipient_eks: *const CtaiByteSlice,
        recipient_count: usize,
        recipient_mode: u32,
        plaintext: *const u8,
        plaintext_len: usize,
        aad: *const u8,
        aad_len: usize,
        out_envelope: *mut CtaiBuffer,
    ) -> i32 {
        run_ffi_i32(|| {
            // SAFETY: All pointers are validated non-null and bounded before reads.
            unsafe {
                init_out_buffer(out_envelope)?;
                if sender_key.is_null() || recipient_eks.is_null() {
                    return Err(CTAI_ERR_NULL_POINTER);
                }
                let pol = read_policy(policy)?;
                let mode = parse_recipient_mode(recipient_mode)?;
                if recipient_count == 0 || recipient_count > MAX_RECIPIENTS {
                    return Err(CTAI_ERR_MALFORMED_HEADER);
                }
                let slice_arr = core::slice::from_raw_parts(recipient_eks, recipient_count);
                let mut ek_slices: Vec<&[u8]> = Vec::with_capacity(recipient_count);
                for s in slice_arr {
                    ek_slices.push(read_required_bytes(s.ptr, s.len)?);
                }
                let pt = read_bytes(plaintext, plaintext_len)?;
                let aad_bytes = read_bytes(aad, aad_len)?;
                let key = &*sender_key.cast::<PreparedSigState>();
                let env = dispatch_multi_seal_prepared(key, &pol, &ek_slices, mode, pt, aad_bytes)?;
                *out_envelope = CtaiBuffer::from_vec(env);
            }
            Ok(())
        })
    }

    /// Signs a `0x03 = Signed` envelope using a cached `CtaiPreparedSigKey`.
    ///
    /// # Safety
    /// `sender_key` must be a live handle; remaining pointers follow the contract in `ctai.h`.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn ctai_sign_prepared(
        sender_key: *const CtaiPreparedSigKey,
        policy: *const CtaiPolicy,
        message: *const u8,
        message_len: usize,
        aad: *const u8,
        aad_len: usize,
        detached: u8,
        out_envelope: *mut CtaiBuffer,
    ) -> i32 {
        run_ffi_i32(|| {
            // SAFETY: All pointers are validated non-null before dereference.
            unsafe {
                init_out_buffer(out_envelope)?;
                if sender_key.is_null() {
                    return Err(CTAI_ERR_NULL_POINTER);
                }
                let pol = read_policy(policy)?;
                let msg = read_bytes(message, message_len)?;
                let aad_bytes = read_bytes(aad, aad_len)?;
                let key = &*sender_key.cast::<PreparedSigState>();
                let env = dispatch_sign_prepared(key, &pol, msg, aad_bytes, detached != 0)?;
                *out_envelope = CtaiBuffer::from_vec(env);
            }
            Ok(())
        })
    }

    /// Zero-allocation caller-buffer streaming chunk seal.
    ///
    /// Writes sealed wire bytes directly into `out_buf[..out_cap]` and stores the written length
    /// into `*out_len`. If `out_cap` is smaller than required, stores the exact required byte
    /// length into `*out_len`, leaves stream state unchanged, and returns `CTAI_ERR_BUFFER_TOO_SMALL`.
    ///
    /// # Safety
    /// `sealer` and `out_len` must be non-null; `plaintext`, `out_buf`, and `out_len` must point
    /// to valid, mutually disjoint, non-wrapping memory ranges for their declared lengths.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn ctai_stream_sealer_seal_chunk_into(
        sealer: *mut CtaiStreamSealer,
        plaintext: *const u8,
        plaintext_len: usize,
        is_final: u8,
        out_buf: *mut u8,
        out_cap: usize,
        out_len: *mut usize,
    ) -> i32 {
        run_ffi_i32(|| {
            let out_len_rng = checked_range(out_len, 1)?;
            check_into_disjoint(plaintext, plaintext_len, out_buf, out_cap, out_len)?;
            let out_buf_rng = if out_cap == 0 {
                (0, 0)
            } else {
                checked_range(out_buf, out_cap)?
            };
            let pt_rng = opt_checked_range(plaintext, plaintext_len)?;
            let sealer_rng = opt_checked_range(sealer.cast::<SealerState>(), 1)?;
            check_ranges_disjoint(&[sealer_rng], &[pt_rng, out_buf_rng, out_len_rng])?;
            // SAFETY: `out_len` validated non-null, aligned, and disjoint from all inputs/outputs.
            unsafe {
                *out_len = 0;
            }
            if sealer.is_null() {
                return Err(CTAI_ERR_NULL_POINTER);
            }
            // SAFETY: Pointers, disjointness, and bounds validated before slice creation.
            unsafe {
                let pt = read_bytes(plaintext, plaintext_len)?;
                let dst = read_mut_bytes(out_buf, out_cap)?;
                let state = &mut *sealer.cast::<SealerState>();
                match state.seal_chunk_into(pt, is_final != 0, dst) {
                    Ok(written) => {
                        *out_len = written;
                        Ok(())
                    }
                    Err((code, required)) => {
                        *out_len = required;
                        Err(code)
                    }
                }
            }
        })
    }

    /// Zero-allocation caller-buffer streaming chunk open.
    ///
    /// Writes authenticated plaintext directly into `out_buf[..out_cap]` and stores the written
    /// length into `*out_len`. If `out_cap` is smaller than required, stores the exact required
    /// byte length into `*out_len`, leaves stream state unchanged, and returns `CTAI_ERR_BUFFER_TOO_SMALL`.
    ///
    /// # Safety
    /// `opener` and `out_len` must be non-null; `chunk`, `out_buf`, and `out_len` must point
    /// to valid, mutually disjoint, non-wrapping memory ranges for their declared lengths.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn ctai_stream_opener_open_chunk_into(
        opener: *mut CtaiStreamOpener,
        chunk: *const u8,
        chunk_len: usize,
        out_buf: *mut u8,
        out_cap: usize,
        out_len: *mut usize,
    ) -> i32 {
        run_ffi_i32(|| {
            let out_len_rng = checked_range(out_len, 1)?;
            check_into_disjoint(chunk, chunk_len, out_buf, out_cap, out_len)?;
            let out_buf_rng = if out_cap == 0 {
                (0, 0)
            } else {
                checked_range(out_buf, out_cap)?
            };
            let chunk_rng = opt_checked_range(chunk, chunk_len)?;
            let opener_rng = opt_checked_range(opener.cast::<OpenerState>(), 1)?;
            check_ranges_disjoint(&[opener_rng], &[chunk_rng, out_buf_rng, out_len_rng])?;
            // SAFETY: `out_len` validated non-null, aligned, and disjoint from all inputs/outputs.
            unsafe {
                *out_len = 0;
            }
            if opener.is_null() {
                return Err(CTAI_ERR_NULL_POINTER);
            }
            // SAFETY: Pointers, disjointness, and bounds validated before slice creation.
            unsafe {
                let chunk_bytes = read_bytes(chunk, chunk_len)?;
                let dst = read_mut_bytes(out_buf, out_cap)?;
                let state = &mut *opener.cast::<OpenerState>();
                match state.open_chunk_into(chunk_bytes, dst) {
                    Ok(written) => {
                        *out_len = written;
                        Ok(())
                    }
                    Err((code, required)) => {
                        *out_len = required;
                        Err(code)
                    }
                }
            }
        })
    }

    /// Opens up to `65,536` `0x01 = SingleRecip` envelopes (up to `MAX_BATCH_AGGREGATE_BYTES`,
    /// 256 MiB summed across envelope slices) in a single multi-core FFI crossing using a cached
    /// `CtaiExpandedKemKey`.
    ///
    /// Writes each per-envelope status into `out_statuses[i]` and each decrypted plaintext buffer
    /// into `out_plaintexts[i]` (which the caller must free via `ctai_buffer_free`).
    ///
    /// # Safety
    /// When `count > 0`, `envelopes`, `out_plaintexts`, and `out_statuses` must point to `count`
    /// valid aligned elements; if `aads_opt` is non-null it must point to `count` valid aligned
    /// `CtaiByteSlice`s. `out_plaintexts` and `out_statuses` must not wrap the address space,
    /// must not overlap each other, and must not overlap `recipient_key`, `policy`,
    /// `expected_sender_vk_opt`, `envelopes`, `aads_opt`, or any per-item slice referenced by
    /// `envelopes[i]` or `aads_opt[i]`. Any overlap or wraparound is rejected with
    /// `CTAI_ERR_INVALID_ARGUMENT` before writing to any output slot.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn ctai_open_batch_expanded(
        recipient_key: *const CtaiExpandedKemKey,
        policy: *const CtaiPolicy,
        expected_sender_vk_opt: *const u8,
        expected_sender_vk_len: usize,
        envelopes: *const CtaiByteSlice,
        aads_opt: *const CtaiByteSlice,
        count: usize,
        out_plaintexts: *mut CtaiBuffer,
        out_statuses: *mut i32,
    ) -> i32 {
        run_ffi_i32(|| {
            // SAFETY: All pointer, count, wraparound, and disjointness invariants are checked
            // before reading descriptor arrays, initializing outputs, or creating Rust slices.
            unsafe {
                if count > MAX_BATCH_COUNT {
                    return Err(CTAI_ERR_INVALID_ARGUMENT);
                }
                if count == 0 {
                    let _ = checked_range(recipient_key.cast::<ExpandedKemState>(), 1)?;
                    let _ = checked_range(policy, 1)?;
                    let pol = read_policy(policy)?;
                    let exp_vk = read_opt_bytes(expected_sender_vk_opt, expected_sender_vk_len)?;
                    let key = &*recipient_key.cast::<ExpandedKemState>();
                    let _ = dispatch_open_batch_expanded(key, &pol, exp_vk, &[], &[])?;
                    return Ok(());
                }

                let key_range = checked_range(recipient_key.cast::<ExpandedKemState>(), 1)?;
                let pol_range = checked_range(policy, 1)?;
                let out_pt_range = checked_range(out_plaintexts, count)?;
                let out_st_range = checked_range(out_statuses, count)?;
                let env_arr_range = checked_range(envelopes, count)?;
                let aad_arr_range = if aads_opt.is_null() {
                    (0, 0)
                } else {
                    checked_range(aads_opt, count)?
                };
                let vk_range = if expected_sender_vk_opt.is_null() {
                    if expected_sender_vk_len > 0 {
                        return Err(CTAI_ERR_NULL_POINTER);
                    }
                    (0, 0)
                } else {
                    checked_range(expected_sender_vk_opt, expected_sender_vk_len)?
                };

                if ranges_overlap(
                    out_pt_range.0,
                    out_pt_range.1,
                    out_st_range.0,
                    out_st_range.1,
                ) {
                    return Err(CTAI_ERR_INVALID_ARGUMENT);
                }
                let outputs = [out_pt_range, out_st_range];
                for &(inp_start, inp_len) in
                    &[env_arr_range, aad_arr_range, vk_range, pol_range, key_range]
                {
                    for &(out_start, out_len) in &outputs {
                        if ranges_overlap(inp_start, inp_len, out_start, out_len) {
                            return Err(CTAI_ERR_INVALID_ARGUMENT);
                        }
                    }
                }

                let env_arr = core::slice::from_raw_parts(envelopes, count);
                let mut env_slices: Vec<&[u8]> = Vec::with_capacity(count);
                for s in env_arr {
                    check_disjoint_from_outputs(s.ptr, s.len, &outputs)?;
                    env_slices.push(read_bytes(s.ptr, s.len)?);
                }
                let mut aad_slices: Vec<&[u8]> = Vec::with_capacity(count);
                if aads_opt.is_null() {
                    aad_slices.resize(count, &[]);
                } else {
                    for s in core::slice::from_raw_parts(aads_opt, count) {
                        check_disjoint_from_outputs(s.ptr, s.len, &outputs)?;
                        aad_slices.push(read_bytes(s.ptr, s.len)?);
                    }
                }

                for buf in core::slice::from_raw_parts_mut(out_plaintexts, count) {
                    *buf = CtaiBuffer::empty();
                }
                for st in core::slice::from_raw_parts_mut(out_statuses, count) {
                    *st = CTAI_ERR_INVALID_ARGUMENT;
                }

                let pol = read_policy(policy)?;
                let exp_vk = read_opt_bytes(expected_sender_vk_opt, expected_sender_vk_len)?;
                let key = &*recipient_key.cast::<ExpandedKemState>();
                let results =
                    dispatch_open_batch_expanded(key, &pol, exp_vk, &env_slices, &aad_slices)?;
                let out_bufs = core::slice::from_raw_parts_mut(out_plaintexts, count);
                let out_sts = core::slice::from_raw_parts_mut(out_statuses, count);
                for ((res, dst_buf), dst_st) in results
                    .into_iter()
                    .zip(out_bufs.iter_mut())
                    .zip(out_sts.iter_mut())
                {
                    match res {
                        Ok(mut pt) => {
                            let vec = core::mem::take(&mut *pt);
                            *dst_buf = CtaiBuffer::from_vec(vec);
                            *dst_st = CTAI_OK;
                        }
                        Err(code) => {
                            *dst_buf = CtaiBuffer::empty();
                            *dst_st = code;
                        }
                    }
                }
            }
            Ok(())
        })
    }

    /// Verifies up to `65,536` `0x03 = Signed` envelopes (up to `MAX_BATCH_AGGREGATE_BYTES`,
    /// 256 MiB summed across envelope and detached-message slices) in a single multi-core FFI
    /// crossing, parsing `sender_vk` once and storing per-item results in `out_statuses[i]`.
    ///
    /// # Safety
    /// When `count > 0`, `envelopes` and `out_statuses` must point to `count` valid aligned
    /// elements; non-null `detached_msgs_opt` / `aads_opt` must each point to `count` valid
    /// aligned `CtaiByteSlice`s. `out_statuses` must not wrap the address space and must not
    /// overlap `policy`, `sender_vk`, `envelopes`, `detached_msgs_opt`, `aads_opt`, or any
    /// per-item slice referenced by `envelopes[i]`, `detached_msgs_opt[i]`, or `aads_opt[i]`.
    /// Any overlap or wraparound is rejected with `CTAI_ERR_INVALID_ARGUMENT` before writing
    /// to any output slot.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn ctai_verify_batch(
        suite_id: u16,
        policy: *const CtaiPolicy,
        sender_vk: *const u8,
        sender_vk_len: usize,
        envelopes: *const CtaiByteSlice,
        detached_msgs_opt: *const CtaiByteSlice,
        aads_opt: *const CtaiByteSlice,
        count: usize,
        out_statuses: *mut i32,
    ) -> i32 {
        run_ffi_i32(|| {
            // SAFETY: All pointer, count, wraparound, and disjointness invariants are checked
            // before reading descriptor arrays, initializing outputs, or creating Rust slices.
            unsafe {
                if count > MAX_BATCH_COUNT {
                    return Err(CTAI_ERR_INVALID_ARGUMENT);
                }
                if count == 0 {
                    let _ = checked_range(policy, 1)?;
                    let pol = read_policy(policy)?;
                    if !is_known_suite(suite_id) {
                        return Err(CTAI_ERR_INVALID_ARGUMENT);
                    }
                    let vk = read_required_bytes(sender_vk, sender_vk_len)?;
                    let _ = dispatch_verify_batch(suite_id, &pol, vk, &[], None, &[])?;
                    return Ok(());
                }

                let pol_range = checked_range(policy, 1)?;
                if sender_vk.is_null() {
                    return Err(CTAI_ERR_NULL_POINTER);
                }
                let vk_range = checked_range(sender_vk, sender_vk_len)?;
                let out_st_range = checked_range(out_statuses, count)?;
                let env_arr_range = checked_range(envelopes, count)?;
                let det_arr_range = if detached_msgs_opt.is_null() {
                    (0, 0)
                } else {
                    checked_range(detached_msgs_opt, count)?
                };
                let aad_arr_range = if aads_opt.is_null() {
                    (0, 0)
                } else {
                    checked_range(aads_opt, count)?
                };

                let outputs = [out_st_range];
                for &(inp_start, inp_len) in &[
                    env_arr_range,
                    det_arr_range,
                    aad_arr_range,
                    vk_range,
                    pol_range,
                ] {
                    if ranges_overlap(inp_start, inp_len, out_st_range.0, out_st_range.1) {
                        return Err(CTAI_ERR_INVALID_ARGUMENT);
                    }
                }

                let mut env_slices: Vec<&[u8]> = Vec::with_capacity(count);
                for s in core::slice::from_raw_parts(envelopes, count) {
                    check_disjoint_from_outputs(s.ptr, s.len, &outputs)?;
                    env_slices.push(read_bytes(s.ptr, s.len)?);
                }
                let det_vec: Option<Vec<Option<&[u8]>>> = if detached_msgs_opt.is_null() {
                    None
                } else {
                    let mut v = Vec::with_capacity(count);
                    for s in core::slice::from_raw_parts(detached_msgs_opt, count) {
                        check_disjoint_from_outputs(s.ptr, s.len, &outputs)?;
                        v.push(read_opt_bytes(s.ptr, s.len)?);
                    }
                    Some(v)
                };
                let mut aad_slices: Vec<&[u8]> = Vec::with_capacity(count);
                if aads_opt.is_null() {
                    aad_slices.resize(count, &[]);
                } else {
                    for s in core::slice::from_raw_parts(aads_opt, count) {
                        check_disjoint_from_outputs(s.ptr, s.len, &outputs)?;
                        aad_slices.push(read_bytes(s.ptr, s.len)?);
                    }
                }

                for st in core::slice::from_raw_parts_mut(out_statuses, count) {
                    *st = CTAI_ERR_INVALID_ARGUMENT;
                }

                let pol = read_policy(policy)?;
                if !is_known_suite(suite_id) {
                    return Err(CTAI_ERR_INVALID_ARGUMENT);
                }
                let vk = read_required_bytes(sender_vk, sender_vk_len)?;
                let statuses = dispatch_verify_batch(
                    suite_id,
                    &pol,
                    vk,
                    &env_slices,
                    det_vec.as_deref(),
                    &aad_slices,
                )?;
                let out_sts = core::slice::from_raw_parts_mut(out_statuses, count);
                for (dst, src) in out_sts.iter_mut().zip(statuses) {
                    *dst = src;
                }
            }
            Ok(())
        })
    }

    fn opt_checked_range<T>(ptr: *const T, count: usize) -> Result<(usize, usize), i32> {
        if ptr.is_null() {
            Ok((0, 0))
        } else {
            checked_range(ptr, count)
        }
    }

    fn check_ranges_disjoint(a: &[(usize, usize)], b: &[(usize, usize)]) -> Result<(), i32> {
        for &(a_start, a_len) in a {
            for &(b_start, b_len) in b {
                if ranges_overlap(a_start, a_len, b_start, b_len) {
                    return Err(CTAI_ERR_INVALID_ARGUMENT);
                }
            }
        }
        Ok(())
    }

    fn check_pairwise_disjoint(ranges: &[(usize, usize)]) -> Result<(), i32> {
        for (i, &(a_start, a_len)) in ranges.iter().enumerate() {
            if let Some(rest) = ranges.get(i.saturating_add(1)..) {
                for &(b_start, b_len) in rest {
                    if ranges_overlap(a_start, a_len, b_start, b_len) {
                        return Err(CTAI_ERR_INVALID_ARGUMENT);
                    }
                }
            }
        }
        Ok(())
    }

    /* ----------------------------------------------------------------------
     * 0x05 SessionChannel C99 FFI Exports
     * ---------------------------------------------------------------------- */

    /// Initiates Flight 1 of a 2-flight 1-RTT `0x05 = SessionChannel` handshake.
    ///
    /// # Safety
    /// Pointer arguments must satisfy the null, disjointness, and length contract in `ctai.h`.
    #[unsafe(no_mangle)]
    #[allow(clippy::too_many_arguments)]
    pub unsafe extern "C" fn ctai_session_initiate(
        suite_id: u16,
        policy: *const CtaiPolicy,
        responder_ek: *const u8,
        responder_ek_len: usize,
        aad_opt: *const u8,
        aad_len: usize,
        out_pending: *mut *mut CtaiSessionPending,
        out_client_hello: *mut CtaiBuffer,
    ) -> i32 {
        run_ffi_i32(|| {
            // SAFETY: Output/input ranges and alignment are validated before any reads or writes.
            unsafe {
                let pend_rng = opt_checked_range(out_pending, 1)?;
                let hello_rng = opt_checked_range(out_client_hello, 1)?;
                let pol_rng = opt_checked_range(policy, 1)?;
                let ek_rng = opt_checked_range(responder_ek, responder_ek_len)?;
                let aad_rng = opt_checked_range(aad_opt, aad_len)?;
                check_pairwise_disjoint(&[pend_rng, hello_rng])?;
                check_ranges_disjoint(&[pend_rng, hello_rng], &[pol_rng, ek_rng, aad_rng])?;

                if !out_pending.is_null() {
                    *out_pending = ptr::null_mut();
                }
                if !out_client_hello.is_null() {
                    *out_client_hello = CtaiBuffer::empty();
                }
                if out_pending.is_null() || out_client_hello.is_null() {
                    return Err(CTAI_ERR_NULL_POINTER);
                }
                let pol = read_policy(policy)?;
                if !is_known_suite(suite_id) {
                    return Err(CTAI_ERR_INVALID_ARGUMENT);
                }
                let ek = read_required_bytes(responder_ek, responder_ek_len)?;
                let aad = read_bytes(aad_opt, aad_len)?;
                let (pending_state, client_hello) =
                    dispatch_session_initiate(suite_id, &pol, ek, aad)?;
                *out_pending = Box::into_raw(Box::new(pending_state)).cast::<CtaiSessionPending>();
                *out_client_hello = CtaiBuffer::from_vec(client_hello);
            }
            Ok(())
        })
    }

    /// Accepts Flight 1 (`client_hello`) of a `0x05 = SessionChannel` handshake using a cached
    /// `CtaiExpandedKemKey` matching `suite_id`.
    ///
    /// # Safety
    /// Pointer arguments must satisfy the null, disjointness, and length contract in `ctai.h`.
    #[unsafe(no_mangle)]
    #[allow(clippy::too_many_arguments)]
    pub unsafe extern "C" fn ctai_session_accept_expanded(
        suite_id: u16,
        policy: *const CtaiPolicy,
        responder_dk: *const CtaiExpandedKemKey,
        client_hello: *const u8,
        client_hello_len: usize,
        aad_opt: *const u8,
        aad_len: usize,
        out_channel: *mut *mut CtaiSessionChannel,
        out_server_hello: *mut CtaiBuffer,
    ) -> i32 {
        run_ffi_i32(|| {
            // SAFETY: Output/input ranges and alignment are validated before any reads or writes.
            unsafe {
                let chan_rng = opt_checked_range(out_channel, 1)?;
                let sh_rng = opt_checked_range(out_server_hello, 1)?;
                let pol_rng = opt_checked_range(policy, 1)?;
                let dk_rng = opt_checked_range(responder_dk.cast::<ExpandedKemState>(), 1)?;
                let ch_rng = opt_checked_range(client_hello, client_hello_len)?;
                let aad_rng = opt_checked_range(aad_opt, aad_len)?;
                check_pairwise_disjoint(&[chan_rng, sh_rng])?;
                check_ranges_disjoint(&[chan_rng, sh_rng], &[pol_rng, dk_rng, ch_rng, aad_rng])?;

                if !out_channel.is_null() {
                    *out_channel = ptr::null_mut();
                }
                if !out_server_hello.is_null() {
                    *out_server_hello = CtaiBuffer::empty();
                }
                if out_channel.is_null() || out_server_hello.is_null() || responder_dk.is_null() {
                    return Err(CTAI_ERR_NULL_POINTER);
                }
                let pol = read_policy(policy)?;
                if !is_known_suite(suite_id) {
                    return Err(CTAI_ERR_INVALID_ARGUMENT);
                }
                let ch_bytes = read_bytes(client_hello, client_hello_len)?;
                let aad = read_bytes(aad_opt, aad_len)?;
                let dk_state = &*responder_dk.cast::<ExpandedKemState>();
                let (chan_state, server_hello) =
                    dispatch_session_accept_expanded(suite_id, &pol, dk_state, ch_bytes, aad)?;
                *out_channel = Box::into_raw(Box::new(chan_state)).cast::<CtaiSessionChannel>();
                *out_server_hello = CtaiBuffer::from_vec(server_hello);
            }
            Ok(())
        })
    }

    /// Completes the initiator 1-RTT handshake by authenticating `server_hello` and producing
    /// `*out_channel`. Callers MUST still free `pending` via `ctai_session_pending_free`.
    ///
    /// # Safety
    /// `pending` must be a live handle from `ctai_session_initiate`; `out_channel` must be non-null.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn ctai_session_finish_initiator(
        pending: *mut CtaiSessionPending,
        server_hello: *const u8,
        server_hello_len: usize,
        out_channel: *mut *mut CtaiSessionChannel,
    ) -> i32 {
        run_ffi_i32(|| {
            // SAFETY: Output/input ranges and alignment are validated before any reads or writes.
            unsafe {
                let out_rng = checked_range(out_channel, 1)?;
                let pend_rng = opt_checked_range(pending.cast::<SessionPendingState>(), 1)?;
                let sh_rng = opt_checked_range(server_hello, server_hello_len)?;
                check_ranges_disjoint(&[out_rng], &[pend_rng, sh_rng])?;
                check_ranges_disjoint(&[pend_rng], &[sh_rng])?;

                *out_channel = ptr::null_mut();
                if pending.is_null() {
                    return Err(CTAI_ERR_NULL_POINTER);
                }
                let sh_bytes = read_bytes(server_hello, server_hello_len)?;
                let state = &mut *pending.cast::<SessionPendingState>();
                let chan_state = state.finish(sh_bytes)?;
                *out_channel = Box::into_raw(Box::new(chan_state)).cast::<CtaiSessionChannel>();
            }
            Ok(())
        })
    }

    /// Sets the symmetric `Key Phase` frame rotation threshold (`64..=1,048,576`) on `channel`.
    ///
    /// # Safety
    /// `channel` must be an active `CtaiSessionChannel` handle.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn ctai_session_set_key_phase_limit(
        channel: *mut CtaiSessionChannel,
        limit: u64,
    ) -> i32 {
        run_ffi_i32(|| {
            let _ = checked_range(channel.cast::<SessionChannelState>(), 1)?;
            // SAFETY: `channel` is validated non-null, aligned, and non-wrapping.
            let state = unsafe { &mut *channel.cast::<SessionChannelState>() };
            state.set_key_phase_limit(limit)
        })
    }

    /// Computes the exact wire byte length produced when sealing `plaintext_len` bytes on `channel`.
    ///
    /// # Safety
    /// `channel` and `out_wire_len` must be valid, non-null, and disjoint.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn ctai_session_frame_wire_len(
        channel: *const CtaiSessionChannel,
        plaintext_len: usize,
        out_wire_len: *mut usize,
    ) -> i32 {
        run_ffi_i32(|| {
            // SAFETY: Output/input ranges validated before writing.
            unsafe {
                let out_rng = checked_range(out_wire_len, 1)?;
                let ch_rng = opt_checked_range(channel.cast::<SessionChannelState>(), 1)?;
                check_ranges_disjoint(&[out_rng], &[ch_rng])?;
                *out_wire_len = 0;
                if channel.is_null() {
                    return Err(CTAI_ERR_NULL_POINTER);
                }
                let state = &*channel.cast::<SessionChannelState>();
                let len = state.frame_wire_len(plaintext_len)?;
                *out_wire_len = len;
            }
            Ok(())
        })
    }

    /// Zero-allocation caller-buffer `0x05` data frame seal.
    ///
    /// # Safety
    /// `channel` and `out_written` must be non-null; `plaintext`, `out_buf`, `out_written`, and
    /// `channel` must point to valid, mutually disjoint, non-wrapping memory ranges.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn ctai_session_seal_frame_into(
        channel: *mut CtaiSessionChannel,
        plaintext: *const u8,
        plaintext_len: usize,
        out_buf: *mut u8,
        out_cap: usize,
        out_written: *mut usize,
    ) -> i32 {
        run_ffi_i32(|| {
            if out_written.is_null() {
                return Err(CTAI_ERR_NULL_POINTER);
            }
            let out_w_rng = checked_range(out_written, 1)?;
            check_into_disjoint(plaintext, plaintext_len, out_buf, out_cap, out_written)?;
            let out_buf_rng = if out_cap == 0 {
                (0, 0)
            } else {
                checked_range(out_buf, out_cap)?
            };
            let pt_rng = opt_checked_range(plaintext, plaintext_len)?;
            let ch_rng = opt_checked_range(channel.cast::<SessionChannelState>(), 1)?;
            check_ranges_disjoint(&[ch_rng], &[pt_rng, out_buf_rng, out_w_rng])?;
            // SAFETY: `out_written` validated non-null, aligned, and disjoint from all inputs/outputs.
            unsafe {
                *out_written = 0;
            }
            if channel.is_null() {
                return Err(CTAI_ERR_NULL_POINTER);
            }
            // SAFETY: Pointers, disjointness, and bounds validated before slice creation.
            unsafe {
                let pt = read_bytes(plaintext, plaintext_len)?;
                let dst = read_mut_bytes(out_buf, out_cap)?;
                let state = &mut *channel.cast::<SessionChannelState>();
                match state.seal_frame_into(pt, dst) {
                    Ok(written) => {
                        *out_written = written;
                        Ok(())
                    }
                    Err((code, required)) => {
                        *out_written = required;
                        Err(code)
                    }
                }
            }
        })
    }

    /// Zero-allocation caller-buffer `0x05` data frame open.
    ///
    /// # Safety
    /// `channel` and `out_written` must be non-null; `frame`, `out_buf`, `out_written`, and
    /// `channel` must point to valid, mutually disjoint, non-wrapping memory ranges.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn ctai_session_open_frame_into(
        channel: *mut CtaiSessionChannel,
        frame: *const u8,
        frame_len: usize,
        out_buf: *mut u8,
        out_cap: usize,
        out_written: *mut usize,
    ) -> i32 {
        run_ffi_i32(|| {
            if out_written.is_null() {
                return Err(CTAI_ERR_NULL_POINTER);
            }
            let out_w_rng = checked_range(out_written, 1)?;
            check_into_disjoint(frame, frame_len, out_buf, out_cap, out_written)?;
            let out_buf_rng = if out_cap == 0 {
                (0, 0)
            } else {
                checked_range(out_buf, out_cap)?
            };
            let frame_rng = opt_checked_range(frame, frame_len)?;
            let ch_rng = opt_checked_range(channel.cast::<SessionChannelState>(), 1)?;
            check_ranges_disjoint(&[ch_rng], &[frame_rng, out_buf_rng, out_w_rng])?;
            // SAFETY: `out_written` validated non-null, aligned, and disjoint from all inputs/outputs.
            unsafe {
                *out_written = 0;
            }
            if channel.is_null() {
                return Err(CTAI_ERR_NULL_POINTER);
            }
            // SAFETY: Pointers, disjointness, and bounds validated before slice creation.
            unsafe {
                let frame_bytes = read_bytes(frame, frame_len)?;
                let dst = read_mut_bytes(out_buf, out_cap)?;
                let state = &mut *channel.cast::<SessionChannelState>();
                match state.open_frame_into(frame_bytes, dst) {
                    Ok(written) => {
                        *out_written = written;
                        Ok(())
                    }
                    Err((code, required)) => {
                        *out_written = required;
                        Err(code)
                    }
                }
            }
        })
    }

    /// Initiates an initiator-owned single-flight async Triple-Hedge PQ PCS rekey on `channel`.
    ///
    /// # Safety
    /// Pointer arguments must satisfy the null, disjointness, and length contract in `ctai.h`.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn ctai_session_initiate_pq_rekey(
        channel: *mut CtaiSessionChannel,
        policy: *const CtaiPolicy,
        peer_ek: *const u8,
        peer_ek_len: usize,
        out_pending_rekey: *mut *mut CtaiSessionPendingRekey,
        out_rekey_wire: *mut CtaiBuffer,
    ) -> i32 {
        run_ffi_i32(|| {
            // SAFETY: Output/input ranges and alignment validated before reads/writes.
            unsafe {
                let rk_rng = opt_checked_range(out_pending_rekey, 1)?;
                let wire_rng = opt_checked_range(out_rekey_wire, 1)?;
                let ch_rng = opt_checked_range(channel.cast::<SessionChannelState>(), 1)?;
                let pol_rng = opt_checked_range(policy, 1)?;
                let ek_rng = opt_checked_range(peer_ek, peer_ek_len)?;
                check_pairwise_disjoint(&[rk_rng, wire_rng])?;
                check_ranges_disjoint(&[rk_rng, wire_rng], &[ch_rng, pol_rng, ek_rng])?;
                check_ranges_disjoint(&[ch_rng], &[pol_rng, ek_rng])?;

                if !out_pending_rekey.is_null() {
                    *out_pending_rekey = ptr::null_mut();
                }
                if !out_rekey_wire.is_null() {
                    *out_rekey_wire = CtaiBuffer::empty();
                }
                if out_pending_rekey.is_null() || out_rekey_wire.is_null() || channel.is_null() {
                    return Err(CTAI_ERR_NULL_POINTER);
                }
                let pol = read_policy(policy)?;
                let ek = read_required_bytes(peer_ek, peer_ek_len)?;
                let state = &mut *channel.cast::<SessionChannelState>();
                let (pending_state, wire) = state.initiate_pq_rekey(&pol, ek)?;
                *out_pending_rekey =
                    Box::into_raw(Box::new(pending_state)).cast::<CtaiSessionPendingRekey>();
                *out_rekey_wire = CtaiBuffer::from_vec(wire);
            }
            Ok(())
        })
    }

    /// Applies an incoming `0x05` PQ PCS rekey control frame on the session responder using
    /// a cached `CtaiExpandedKemKey`.
    ///
    /// # Safety
    /// Pointer arguments must satisfy the null and length contract in `ctai.h`.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn ctai_session_apply_pq_rekey_expanded(
        channel: *mut CtaiSessionChannel,
        policy: *const CtaiPolicy,
        own_dk: *const CtaiExpandedKemKey,
        rekey_wire: *const u8,
        rekey_wire_len: usize,
    ) -> i32 {
        run_ffi_i32(|| {
            // SAFETY: Pointers, alignment, disjointness, and slice bounds validated before dereference.
            unsafe {
                if channel.is_null() || own_dk.is_null() {
                    return Err(CTAI_ERR_NULL_POINTER);
                }
                let ch_rng = checked_range(channel.cast::<SessionChannelState>(), 1)?;
                let pol_rng = opt_checked_range(policy, 1)?;
                let dk_rng = checked_range(own_dk.cast::<ExpandedKemState>(), 1)?;
                let wire_rng = opt_checked_range(rekey_wire, rekey_wire_len)?;
                check_ranges_disjoint(&[ch_rng], &[pol_rng, dk_rng, wire_rng])?;

                let pol = read_policy(policy)?;
                let wire = read_bytes(rekey_wire, rekey_wire_len)?;
                let state = &mut *channel.cast::<SessionChannelState>();
                let dk_state = &*own_dk.cast::<ExpandedKemState>();
                state.apply_pq_rekey_expanded(&pol, dk_state, wire)
            }
        })
    }

    /// Atomically activates a previously prepared `CtaiSessionPendingRekey` on `channel`.
    /// Callers MUST still free `pending_rekey` via `ctai_session_pending_rekey_free`.
    ///
    /// # Safety
    /// `channel` and `pending_rekey` must be live handles returned by `ctai-ffi`.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn ctai_session_activate_pq_rekey(
        channel: *mut CtaiSessionChannel,
        pending_rekey: *mut CtaiSessionPendingRekey,
    ) -> i32 {
        run_ffi_i32(|| {
            if channel.is_null() || pending_rekey.is_null() {
                return Err(CTAI_ERR_NULL_POINTER);
            }
            let ch_rng = checked_range(channel.cast::<SessionChannelState>(), 1)?;
            let rk_rng = checked_range(pending_rekey.cast::<SessionPendingRekeyState>(), 1)?;
            check_ranges_disjoint(&[ch_rng], &[rk_rng])?;
            // SAFETY: Both handles are validated non-null, aligned, and disjoint.
            unsafe {
                let state = &mut *channel.cast::<SessionChannelState>();
                let pend_state = &mut *pending_rekey.cast::<SessionPendingRekeyState>();
                state.activate_pq_rekey(pend_state)
            }
        })
    }

    /// Cancels an unactivated local PQ PCS rekey on the session initiator.
    ///
    /// # Safety
    /// `channel` must be a live `CtaiSessionChannel` handle.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn ctai_session_cancel_pending_pq_rekey(
        channel: *mut CtaiSessionChannel,
    ) -> i32 {
        run_ffi_i32(|| {
            let _ = checked_range(channel.cast::<SessionChannelState>(), 1)?;
            // SAFETY: `channel` is validated non-null, aligned, and non-wrapping.
            let state = unsafe { &mut *channel.cast::<SessionChannelState>() };
            state.cancel_pending_pq_rekey()
        })
    }

    /// Queries live session metadata. Every `out_*` pointer is optional (`NULL` skips that field).
    ///
    /// # Safety
    /// `channel` must be non-null; non-null `out_*` pointers must be aligned and mutually disjoint.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn ctai_session_info(
        channel: *const CtaiSessionChannel,
        out_suite_id: *mut u16,
        out_pq_rekey_epoch: *mut u32,
        out_tx_phase_gen: *mut u64,
        out_rx_phase_gen: *mut u64,
    ) -> i32 {
        run_ffi_i32(|| {
            // SAFETY: All non-null pointers are validated for alignment, wraparound, and disjointness.
            unsafe {
                let s_rng = opt_checked_range(out_suite_id, 1)?;
                let e_rng = opt_checked_range(out_pq_rekey_epoch, 1)?;
                let tx_rng = opt_checked_range(out_tx_phase_gen, 1)?;
                let rx_rng = opt_checked_range(out_rx_phase_gen, 1)?;
                let ch_rng = opt_checked_range(channel.cast::<SessionChannelState>(), 1)?;
                let outs = [s_rng, e_rng, tx_rng, rx_rng];
                check_pairwise_disjoint(&outs)?;
                check_ranges_disjoint(&outs, &[ch_rng])?;

                if channel.is_null() {
                    return Err(CTAI_ERR_NULL_POINTER);
                }
                let state = &*channel.cast::<SessionChannelState>();
                let (suite_id, rekey_epoch, tx_gen, rx_gen) = state.info()?;
                if !out_suite_id.is_null() {
                    *out_suite_id = suite_id;
                }
                if !out_pq_rekey_epoch.is_null() {
                    *out_pq_rekey_epoch = rekey_epoch;
                }
                if !out_tx_phase_gen.is_null() {
                    *out_tx_phase_gen = tx_gen;
                }
                if !out_rx_phase_gen.is_null() {
                    *out_rx_phase_gen = rx_gen;
                }
            }
            Ok(())
        })
    }

    /// Zeroizes and frees a `CtaiSessionPending` handle. Safe on `NULL`.
    ///
    /// # Safety
    /// `pending` must be `NULL` or a handle returned by `ctai_session_initiate` not yet freed.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn ctai_session_pending_free(pending: *mut CtaiSessionPending) {
        let _ = panic::catch_unwind(AssertUnwindSafe(|| {
            if !pending.is_null() {
                // SAFETY: `pending` originated from `Box::into_raw(Box::new(SessionPendingState))`.
                unsafe {
                    drop(Box::from_raw(pending.cast::<SessionPendingState>()));
                }
            }
        }));
    }

    /// Zeroizes and frees a `CtaiSessionChannel` handle. Safe on `NULL`.
    ///
    /// # Safety
    /// `channel` must be `NULL` or a handle returned by `ctai_session_*` not yet freed.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn ctai_session_channel_free(channel: *mut CtaiSessionChannel) {
        let _ = panic::catch_unwind(AssertUnwindSafe(|| {
            if !channel.is_null() {
                // SAFETY: `channel` originated from `Box::into_raw(Box::new(SessionChannelState))`.
                unsafe {
                    drop(Box::from_raw(channel.cast::<SessionChannelState>()));
                }
            }
        }));
    }

    /// Zeroizes and frees a `CtaiSessionPendingRekey` handle. Safe on `NULL`.
    ///
    /// # Safety
    /// `pending_rekey` must be `NULL` or a handle returned by `ctai_session_initiate_pq_rekey`.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn ctai_session_pending_rekey_free(
        pending_rekey: *mut CtaiSessionPendingRekey,
    ) {
        let _ = panic::catch_unwind(AssertUnwindSafe(|| {
            if !pending_rekey.is_null() {
                // SAFETY: `pending_rekey` originated from `Box::into_raw(Box::new(SessionPendingRekeyState))`.
                unsafe {
                    drop(Box::from_raw(
                        pending_rekey.cast::<SessionPendingRekeyState>(),
                    ));
                }
            }
        }));
    }

    /* ----------------------------------------------------------------------
     * 0x07 MerkleBatchSigned C99 FFI Exports
     * ---------------------------------------------------------------------- */

    /// Signs `1..=65,536` independent messages (up to `256 MiB` aggregate leaf bytes) in a single
    /// blinded RFC 9162 Merkle batch using a cached `CtaiPreparedSigKey` matching `suite_id`.
    ///
    /// # Safety
    /// Pointer arguments must satisfy the null, wraparound, and disjointness contract in `ctai.h`.
    #[unsafe(no_mangle)]
    #[allow(clippy::too_many_arguments)]
    pub unsafe extern "C" fn ctai_merkle_sign_batch_prepared(
        suite_id: u16,
        policy: *const CtaiPolicy,
        signer_key: *const CtaiPreparedSigKey,
        messages: *const CtaiByteSlice,
        msg_count: usize,
        aad_opt: *const u8,
        aad_len: usize,
        out_batch: *mut *mut CtaiMerkleBatch,
    ) -> i32 {
        run_ffi_i32(|| {
            // SAFETY: All pointer, count, wraparound, and disjointness invariants are validated
            // before reading descriptor arrays, initializing `*out_batch`, or creating Rust slices.
            unsafe {
                let out_rng = checked_range(out_batch, 1)?;
                let pol_rng = opt_checked_range(policy, 1)?;
                let key_rng = opt_checked_range(signer_key.cast::<PreparedSigState>(), 1)?;
                let aad_rng = opt_checked_range(aad_opt, aad_len)?;
                check_ranges_disjoint(&[out_rng], &[pol_rng, key_rng, aad_rng])?;

                if msg_count == 0 || msg_count > CTAI_MAX_MERKLE_BATCH_LEAVES {
                    *out_batch = ptr::null_mut();
                    return Err(CTAI_ERR_INVALID_ARGUMENT);
                }
                if messages.is_null() {
                    *out_batch = ptr::null_mut();
                    return Err(CTAI_ERR_NULL_POINTER);
                }

                let msg_arr_rng = checked_range(messages, msg_count)?;
                check_ranges_disjoint(&[out_rng], &[msg_arr_rng])?;

                let outputs = [out_rng];
                let mut msg_slices: Vec<&[u8]> = Vec::with_capacity(msg_count);
                let mut agg_bytes: usize = 0;
                let mut cap_exceeded = false;
                for s in core::slice::from_raw_parts(messages, msg_count) {
                    check_disjoint_from_outputs(s.ptr, s.len, &outputs)?;
                    let slice = read_bytes(s.ptr, s.len)?;
                    match agg_bytes.checked_add(slice.len()) {
                        Some(total) if total <= CTAI_MAX_MERKLE_AGGREGATE_BYTES => {
                            agg_bytes = total;
                        }
                        _ => cap_exceeded = true,
                    }
                    msg_slices.push(slice);
                }

                *out_batch = ptr::null_mut();
                if cap_exceeded {
                    return Err(CTAI_ERR_INVALID_ARGUMENT);
                }
                if signer_key.is_null() {
                    return Err(CTAI_ERR_NULL_POINTER);
                }
                let pol = read_policy(policy)?;
                if !is_known_suite(suite_id) {
                    return Err(CTAI_ERR_INVALID_ARGUMENT);
                }
                let aad = read_bytes(aad_opt, aad_len)?;
                let key = &*signer_key.cast::<PreparedSigState>();
                let batch_state =
                    dispatch_merkle_sign_batch_prepared(suite_id, &pol, key, &msg_slices, aad)?;
                *out_batch = Box::into_raw(Box::new(batch_state)).cast::<CtaiMerkleBatch>();
            }
            Ok(())
        })
    }

    /// Copies the signed `0x07` canonical wire header from `batch` into `out_header`.
    ///
    /// # Safety
    /// `batch` and `out_header` must be valid, non-null, and disjoint.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn ctai_merkle_batch_header(
        batch: *const CtaiMerkleBatch,
        out_header: *mut CtaiBuffer,
    ) -> i32 {
        run_ffi_i32(|| {
            // SAFETY: Output/input ranges validated before writes.
            unsafe {
                let out_rng = checked_range(out_header, 1)?;
                let batch_rng = opt_checked_range(batch.cast::<MerkleBatchState>(), 1)?;
                check_ranges_disjoint(&[out_rng], &[batch_rng])?;
                *out_header = CtaiBuffer::empty();
                if batch.is_null() {
                    return Err(CTAI_ERR_NULL_POINTER);
                }
                let state = &*batch.cast::<MerkleBatchState>();
                *out_header = CtaiBuffer::from_vec(state.header_wire());
            }
            Ok(())
        })
    }

    /// Stores the number of leaves signed in `batch` into `*out_count`.
    ///
    /// # Safety
    /// `batch` and `out_count` must be valid, non-null, and disjoint.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn ctai_merkle_batch_leaf_count(
        batch: *const CtaiMerkleBatch,
        out_count: *mut usize,
    ) -> i32 {
        run_ffi_i32(|| {
            // SAFETY: Output/input ranges validated before writes.
            unsafe {
                let out_rng = checked_range(out_count, 1)?;
                let batch_rng = opt_checked_range(batch.cast::<MerkleBatchState>(), 1)?;
                check_ranges_disjoint(&[out_rng], &[batch_rng])?;
                *out_count = 0;
                if batch.is_null() {
                    return Err(CTAI_ERR_NULL_POINTER);
                }
                let state = &*batch.cast::<MerkleBatchState>();
                *out_count = state.leaf_count();
            }
            Ok(())
        })
    }

    /// Extracts the canonical wire inclusion proof for `leaf_index` (`0..leaf_count`).
    ///
    /// # Safety
    /// `batch` and `out_proof` must be valid, non-null, and disjoint.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn ctai_merkle_batch_extract_proof(
        batch: *const CtaiMerkleBatch,
        leaf_index: usize,
        out_proof: *mut CtaiBuffer,
    ) -> i32 {
        run_ffi_i32(|| {
            // SAFETY: Output/input ranges validated before writes.
            unsafe {
                let out_rng = checked_range(out_proof, 1)?;
                let batch_rng = opt_checked_range(batch.cast::<MerkleBatchState>(), 1)?;
                check_ranges_disjoint(&[out_rng], &[batch_rng])?;
                *out_proof = CtaiBuffer::empty();
                if batch.is_null() {
                    return Err(CTAI_ERR_NULL_POINTER);
                }
                let state = &*batch.cast::<MerkleBatchState>();
                let proof_bytes = state.extract_proof_bytes(leaf_index)?;
                *out_proof = CtaiBuffer::from_vec(proof_bytes);
            }
            Ok(())
        })
    }

    /// Authenticates a `0x07` Merkle batch header once against `sender_vk` and `policy`.
    ///
    /// # Safety
    /// Pointer arguments must satisfy the null, disjointness, and length contract in `ctai.h`.
    #[unsafe(no_mangle)]
    #[allow(clippy::too_many_arguments)]
    pub unsafe extern "C" fn ctai_merkle_verify_header(
        suite_id: u16,
        policy: *const CtaiPolicy,
        sender_vk: *const u8,
        sender_vk_len: usize,
        header_wire: *const u8,
        header_wire_len: usize,
        aad_opt: *const u8,
        aad_len: usize,
        out_verified_root: *mut *mut CtaiMerkleVerifiedRoot,
    ) -> i32 {
        run_ffi_i32(|| {
            // SAFETY: Output/input ranges validated before reads/writes.
            unsafe {
                let out_rng = checked_range(out_verified_root, 1)?;
                let pol_rng = opt_checked_range(policy, 1)?;
                let vk_rng = opt_checked_range(sender_vk, sender_vk_len)?;
                let hdr_rng = opt_checked_range(header_wire, header_wire_len)?;
                let aad_rng = opt_checked_range(aad_opt, aad_len)?;
                check_ranges_disjoint(&[out_rng], &[pol_rng, vk_rng, hdr_rng, aad_rng])?;

                *out_verified_root = ptr::null_mut();
                let pol = read_policy(policy)?;
                if !is_known_suite(suite_id) {
                    return Err(CTAI_ERR_INVALID_ARGUMENT);
                }
                let vk = read_required_bytes(sender_vk, sender_vk_len)?;
                let hdr = read_bytes(header_wire, header_wire_len)?;
                let aad = read_bytes(aad_opt, aad_len)?;
                let root_state = dispatch_merkle_verify_header(suite_id, &pol, vk, hdr, aad)?;
                *out_verified_root =
                    Box::into_raw(Box::new(root_state)).cast::<CtaiMerkleVerifiedRoot>();
            }
            Ok(())
        })
    }

    /// Verifies a single item's canonical wire inclusion proof against an authenticated
    /// `CtaiMerkleVerifiedRoot`.
    ///
    /// # Safety
    /// `verified_root` must be non-null; `message` and `proof_wire` follow `ctai.h` slice rules.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn ctai_merkle_verify_item_proof(
        verified_root: *const CtaiMerkleVerifiedRoot,
        message: *const u8,
        message_len: usize,
        proof_wire: *const u8,
        proof_wire_len: usize,
    ) -> i32 {
        run_ffi_i32(|| {
            if verified_root.is_null() {
                return Err(CTAI_ERR_NULL_POINTER);
            }
            // SAFETY: Pointers and slice lengths validated before dereference.
            unsafe {
                let msg = read_bytes(message, message_len)?;
                let proof = read_bytes(proof_wire, proof_wire_len)?;
                let state = &*verified_root.cast::<MerkleVerifiedRootState>();
                state.verify_item_proof(msg, proof)
            }
        })
    }

    /// Zeroizes leaf blinds and frees a `CtaiMerkleBatch` handle. Safe on `NULL`.
    ///
    /// # Safety
    /// `batch` must be `NULL` or a handle returned by `ctai_merkle_sign_batch_prepared`.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn ctai_merkle_batch_free(batch: *mut CtaiMerkleBatch) {
        let _ = panic::catch_unwind(AssertUnwindSafe(|| {
            if !batch.is_null() {
                // SAFETY: `batch` originated from `Box::into_raw(Box::new(MerkleBatchState))`.
                unsafe {
                    drop(Box::from_raw(batch.cast::<MerkleBatchState>()));
                }
            }
        }));
    }

    /// Frees a `CtaiMerkleVerifiedRoot` handle. Safe on `NULL`.
    ///
    /// # Safety
    /// `verified_root` must be `NULL` or a handle returned by `ctai_merkle_verify_header`.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn ctai_merkle_verified_root_free(
        verified_root: *mut CtaiMerkleVerifiedRoot,
    ) {
        let _ = panic::catch_unwind(AssertUnwindSafe(|| {
            if !verified_root.is_null() {
                // SAFETY: `verified_root` originated from `Box::into_raw(Box::new(MerkleVerifiedRootState))`.
                unsafe {
                    drop(Box::from_raw(
                        verified_root.cast::<MerkleVerifiedRootState>(),
                    ));
                }
            }
        }));
    }

    /* ----------------------------------------------------------------------
     * M2 Misuse-Resistant Application Layer C99 FFI Exports
     * ---------------------------------------------------------------------- */

    /// Encodes validated application context entries into canonical `CTAI-CTX-v1` binary TLV AAD.
    ///
    /// # Safety
    /// `entries` must point to `entry_count` valid aligned `CtaiContextEntry` items with readable
    /// key/value slices; `out_aad` must be valid, non-null, and disjoint from all input memory.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn ctai_context_encode_canonical(
        schema_kind: u16,
        schema_version: u16,
        entries: *const CtaiContextEntry,
        entry_count: usize,
        out_aad: *mut CtaiBuffer,
    ) -> i32 {
        run_ffi_i32(|| {
            // SAFETY: Output/input ranges, alignment, and disjointness validated before writes.
            unsafe {
                let out_rng = checked_range(out_aad, 1)?;
                if entry_count == 0 {
                    *out_aad = CtaiBuffer::empty();
                    let canonical =
                        encode_canonical_context_impl(schema_kind, schema_version, &[])?;
                    *out_aad = CtaiBuffer::from_vec(canonical);
                    return Ok(());
                }
                if entry_count > usize::from(u16::MAX) {
                    *out_aad = CtaiBuffer::empty();
                    let _ = encode_canonical_context_impl(schema_kind, schema_version, &[])?;
                    return Err(CTAI_ERR_POLICY_VIOLATION);
                }
                if entries.is_null() {
                    *out_aad = CtaiBuffer::empty();
                    return Err(CTAI_ERR_NULL_POINTER);
                }
                let entries_rng = checked_range(entries, entry_count)?;
                check_ranges_disjoint(&[out_rng], &[entries_rng])?;

                let raw_entries = core::slice::from_raw_parts(entries, entry_count);
                for entry in raw_entries {
                    if !entry.key.is_null() && entry.key_len > 0 {
                        let key_rng = checked_range(entry.key, entry.key_len)?;
                        check_ranges_disjoint(&[out_rng], &[key_rng])?;
                    }
                    if !entry.val.is_null() && entry.val_len > 0 {
                        let val_rng = checked_range(entry.val, entry.val_len)?;
                        check_ranges_disjoint(&[out_rng], &[val_rng])?;
                    }
                }

                // `out_aad` is validated non-null, aligned, and disjoint from all input memory.
                *out_aad = CtaiBuffer::empty();
                let mut pairs: Vec<(&[u8], &[u8])> = Vec::with_capacity(entry_count);
                for entry in raw_entries {
                    let k = read_required_bytes(entry.key, entry.key_len)?;
                    let v = read_required_bytes(entry.val, entry.val_len)?;
                    pairs.push((k, v));
                }

                let canonical = encode_canonical_context_impl(schema_kind, schema_version, &pairs)?;
                *out_aad = CtaiBuffer::from_vec(canonical);
            }
            Ok(())
        })
    }

    /// Seals a sender-authenticated `0x01 = SingleRecip` object bound to canonical `CTAI-CTX-v1`
    /// AAD using a cached `CtaiPreparedSigKey` matching `suite_id` and per-draw `CtaiDrbg`.
    ///
    /// Unconditionally enforces `require_sender_signature = true` regardless of
    /// `policy->require_sender_signature`.
    ///
    /// # Safety
    /// Pointer arguments must satisfy the null, disjointness, and length contract in `ctai.h`.
    #[unsafe(no_mangle)]
    #[allow(clippy::too_many_arguments)]
    pub unsafe extern "C" fn ctai_seal_authenticated_object_prepared(
        suite_id: u16,
        policy: *const CtaiPolicy,
        recipient_ek: *const u8,
        recipient_ek_len: usize,
        sender_key: *const CtaiPreparedSigKey,
        plaintext: *const u8,
        plaintext_len: usize,
        canonical_ctx_aad: *const u8,
        canonical_ctx_aad_len: usize,
        out_envelope: *mut CtaiBuffer,
    ) -> i32 {
        run_ffi_i32(|| {
            // SAFETY: Output/input ranges and alignment validated before reads/writes.
            unsafe {
                let out_rng = checked_range(out_envelope, 1)?;
                let pol_rng = opt_checked_range(policy, 1)?;
                let ek_rng = opt_checked_range(recipient_ek, recipient_ek_len)?;
                let key_rng = opt_checked_range(sender_key.cast::<PreparedSigState>(), 1)?;
                let pt_rng = opt_checked_range(plaintext, plaintext_len)?;
                let aad_rng = opt_checked_range(canonical_ctx_aad, canonical_ctx_aad_len)?;
                check_ranges_disjoint(&[out_rng], &[pol_rng, ek_rng, key_rng, pt_rng, aad_rng])?;

                *out_envelope = CtaiBuffer::empty();
                if sender_key.is_null() {
                    return Err(CTAI_ERR_NULL_POINTER);
                }
                let pol = read_policy(policy)?;
                if !is_known_suite(suite_id) {
                    return Err(CTAI_ERR_INVALID_ARGUMENT);
                }
                let ek = read_required_bytes(recipient_ek, recipient_ek_len)?;
                let pt = read_bytes(plaintext, plaintext_len)?;
                let ctx_aad = read_required_bytes(canonical_ctx_aad, canonical_ctx_aad_len)?;
                let key = &*sender_key.cast::<PreparedSigState>();
                let env = dispatch_seal_authenticated_object_prepared(
                    suite_id, &pol, ek, key, pt, ctx_aad,
                )?;
                *out_envelope = CtaiBuffer::from_vec(env);
            }
            Ok(())
        })
    }

    /// Opens and authenticates a sender-signed `0x01 = SingleRecip` object against a mandatory
    /// `expected_sender_vk` and canonical `CTAI-CTX-v1` AAD using a cached `CtaiExpandedKemKey`.
    ///
    /// Rejects unsigned envelopes with `CTAI_ERR_POLICY_VIOLATION` regardless of
    /// `policy->require_sender_signature`.
    ///
    /// # Safety
    /// Pointer arguments must satisfy the null, disjointness, and length contract in `ctai.h`.
    #[unsafe(no_mangle)]
    #[allow(clippy::too_many_arguments)]
    pub unsafe extern "C" fn ctai_open_authenticated_object_expanded(
        suite_id: u16,
        policy: *const CtaiPolicy,
        recipient_dk: *const CtaiExpandedKemKey,
        expected_sender_vk: *const u8,
        expected_sender_vk_len: usize,
        envelope: *const u8,
        envelope_len: usize,
        canonical_ctx_aad: *const u8,
        canonical_ctx_aad_len: usize,
        out_plaintext: *mut CtaiBuffer,
    ) -> i32 {
        run_ffi_i32(|| {
            // SAFETY: Output/input ranges and alignment validated before reads/writes.
            unsafe {
                let out_rng = checked_range(out_plaintext, 1)?;
                let pol_rng = opt_checked_range(policy, 1)?;
                let dk_rng = opt_checked_range(recipient_dk.cast::<ExpandedKemState>(), 1)?;
                let vk_rng = opt_checked_range(expected_sender_vk, expected_sender_vk_len)?;
                let env_rng = opt_checked_range(envelope, envelope_len)?;
                let aad_rng = opt_checked_range(canonical_ctx_aad, canonical_ctx_aad_len)?;
                check_ranges_disjoint(&[out_rng], &[pol_rng, dk_rng, vk_rng, env_rng, aad_rng])?;

                *out_plaintext = CtaiBuffer::empty();
                if recipient_dk.is_null() {
                    return Err(CTAI_ERR_NULL_POINTER);
                }
                let pol = read_policy(policy)?;
                if !is_known_suite(suite_id) {
                    return Err(CTAI_ERR_INVALID_ARGUMENT);
                }
                let vk = read_required_bytes(expected_sender_vk, expected_sender_vk_len)?;
                let env = read_bytes(envelope, envelope_len)?;
                let ctx_aad = read_required_bytes(canonical_ctx_aad, canonical_ctx_aad_len)?;
                let dk = &*recipient_dk.cast::<ExpandedKemState>();
                let mut pt = dispatch_open_authenticated_object_expanded(
                    suite_id, &pol, dk, vk, env, ctx_aad,
                )?;
                let vec = core::mem::take(&mut *pt);
                *out_plaintext = CtaiBuffer::from_vec(vec);
            }
            Ok(())
        })
    }

    /// Opens a sender-signed `0x01 = SingleRecip` object using a cached `CtaiExpandedKemKey`,
    /// returning both verified plaintext and a serialized third-party verifiable Malone-Lee
    /// `StE` non-repudiation receipt (`CTAI-RCPT-v1`).
    ///
    /// # Safety
    /// `out_plaintext` and `out_receipt` must be non-null, mutually disjoint, and disjoint from
    /// all input buffers.
    #[unsafe(no_mangle)]
    #[allow(clippy::too_many_arguments)]
    pub unsafe extern "C" fn ctai_open_authenticated_object_expanded_with_receipt(
        suite_id: u16,
        policy: *const CtaiPolicy,
        recipient_dk: *const CtaiExpandedKemKey,
        expected_sender_vk: *const u8,
        expected_sender_vk_len: usize,
        envelope: *const u8,
        envelope_len: usize,
        canonical_ctx_aad: *const u8,
        canonical_ctx_aad_len: usize,
        out_plaintext: *mut CtaiBuffer,
        out_receipt: *mut CtaiBuffer,
    ) -> i32 {
        run_ffi_i32(|| {
            // SAFETY: Output/input ranges and pairwise disjointness validated before writes.
            unsafe {
                let pt_rng = opt_checked_range(out_plaintext, 1)?;
                let rcpt_rng = opt_checked_range(out_receipt, 1)?;
                let pol_rng = opt_checked_range(policy, 1)?;
                let dk_rng = opt_checked_range(recipient_dk.cast::<ExpandedKemState>(), 1)?;
                let vk_rng = opt_checked_range(expected_sender_vk, expected_sender_vk_len)?;
                let env_rng = opt_checked_range(envelope, envelope_len)?;
                let aad_rng = opt_checked_range(canonical_ctx_aad, canonical_ctx_aad_len)?;
                check_pairwise_disjoint(&[pt_rng, rcpt_rng])?;
                check_ranges_disjoint(
                    &[pt_rng, rcpt_rng],
                    &[pol_rng, dk_rng, vk_rng, env_rng, aad_rng],
                )?;

                if !out_plaintext.is_null() {
                    *out_plaintext = CtaiBuffer::empty();
                }
                if !out_receipt.is_null() {
                    *out_receipt = CtaiBuffer::empty();
                }
                if out_plaintext.is_null() || out_receipt.is_null() || recipient_dk.is_null() {
                    return Err(CTAI_ERR_NULL_POINTER);
                }
                let pol = read_policy(policy)?;
                if !is_known_suite(suite_id) {
                    return Err(CTAI_ERR_INVALID_ARGUMENT);
                }
                let vk = read_required_bytes(expected_sender_vk, expected_sender_vk_len)?;
                let env = read_bytes(envelope, envelope_len)?;
                let ctx_aad = read_required_bytes(canonical_ctx_aad, canonical_ctx_aad_len)?;
                let dk = &*recipient_dk.cast::<ExpandedKemState>();
                let (mut pt, receipt_bytes) =
                    dispatch_open_authenticated_object_expanded_with_receipt(
                        suite_id, &pol, dk, vk, env, ctx_aad,
                    )?;
                let vec = core::mem::take(&mut *pt);
                *out_plaintext = CtaiBuffer::from_vec(vec);
                *out_receipt = CtaiBuffer::from_vec(receipt_bytes);
            }
            Ok(())
        })
    }

    /// Verifies a serialized `CTAI-RCPT-v1` Malone-Lee Sign-then-Encrypt non-repudiation receipt
    /// using ONLY the sender's public `VerifyingKey` and expected recipient's public
    /// `EncapsulationKey` (zero recipient private key required).
    ///
    /// # Safety
    /// Pointer arguments must satisfy the null and length contract in `ctai.h`.
    #[unsafe(no_mangle)]
    #[allow(clippy::too_many_arguments)]
    pub unsafe extern "C" fn ctai_verify_ste_receipt(
        suite_id: u16,
        policy: *const CtaiPolicy,
        sender_vk: *const u8,
        sender_vk_len: usize,
        expected_recipient_ek: *const u8,
        expected_recipient_ek_len: usize,
        plaintext: *const u8,
        plaintext_len: usize,
        canonical_ctx_aad: *const u8,
        canonical_ctx_aad_len: usize,
        receipt_wire: *const u8,
        receipt_wire_len: usize,
    ) -> i32 {
        run_ffi_i32(|| {
            // SAFETY: All pointer reads validate non-null and length bounds first.
            unsafe {
                let pol = read_policy(policy)?;
                if !is_known_suite(suite_id) {
                    return Err(CTAI_ERR_INVALID_ARGUMENT);
                }
                let vk = read_required_bytes(sender_vk, sender_vk_len)?;
                let recip_ek =
                    read_required_bytes(expected_recipient_ek, expected_recipient_ek_len)?;
                let pt = read_bytes(plaintext, plaintext_len)?;
                let ctx_aad = read_required_bytes(canonical_ctx_aad, canonical_ctx_aad_len)?;
                let rcpt = read_required_bytes(receipt_wire, receipt_wire_len)?;
                dispatch_verify_ste_receipt(suite_id, &pol, vk, recip_ek, pt, ctx_aad, rcpt)
            }
        })
    }

    /// Initializes a `0x04 = StreamChunk` atomic complete-stream opener backed by a cached
    /// `CtaiExpandedKemKey` matching `suite_id` and a bounded in-memory staging sink.
    ///
    /// Retains an internal reference-counted handle so `recipient_dk` may safely be freed while
    /// the returned `CtaiAtomicStreamOpener` remains active.
    ///
    /// # Safety
    /// `out_opener` must be non-null and disjoint from input arguments; the returned handle must
    /// be freed via `ctai_atomic_stream_opener_free`.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn ctai_atomic_stream_opener_new_expanded(
        suite_id: u16,
        policy: *const CtaiPolicy,
        recipient_dk: *const CtaiExpandedKemKey,
        canonical_ctx_aad: *const u8,
        canonical_ctx_aad_len: usize,
        max_output_bytes: usize,
        out_opener: *mut *mut CtaiAtomicStreamOpener,
    ) -> i32 {
        run_ffi_i32(|| {
            // SAFETY: Output/input ranges and alignment validated before reads/writes.
            unsafe {
                let out_rng = checked_range(out_opener, 1)?;
                let pol_rng = opt_checked_range(policy, 1)?;
                let dk_rng = opt_checked_range(recipient_dk.cast::<ExpandedKemState>(), 1)?;
                let aad_rng = opt_checked_range(canonical_ctx_aad, canonical_ctx_aad_len)?;
                check_ranges_disjoint(&[out_rng], &[pol_rng, dk_rng, aad_rng])?;

                *out_opener = ptr::null_mut();
                if recipient_dk.is_null() {
                    return Err(CTAI_ERR_NULL_POINTER);
                }
                let pol = read_policy(policy)?;
                if !is_known_suite(suite_id) {
                    return Err(CTAI_ERR_INVALID_ARGUMENT);
                }
                let ctx_aad = read_required_bytes(canonical_ctx_aad, canonical_ctx_aad_len)?;
                let key = &*recipient_dk.cast::<ExpandedKemState>();
                let state = AtomicStreamOpenerState::new_expanded(
                    suite_id,
                    key,
                    ctx_aad,
                    max_output_bytes,
                    pol,
                )?;
                *out_opener = Box::into_raw(Box::new(state)).cast::<CtaiAtomicStreamOpener>();
            }
            Ok(())
        })
    }

    /// Authenticates and stages the next sequential `0x04 = StreamChunk` frame into `opener`,
    /// revealing ZERO plaintext until `ctai_atomic_stream_finish_and_commit`.
    ///
    /// If `out_is_final` is non-null, writes `1` when the authenticated terminal chunk was
    /// processed and `0` otherwise. Any failure immediately poisons `opener` and zeroizes staged
    /// plaintext.
    ///
    /// # Safety
    /// `opener` must be a live handle; if `out_is_final` is non-null, it must be writable and
    /// disjoint from `opener` and `chunk`.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn ctai_atomic_stream_push_chunk(
        opener: *mut CtaiAtomicStreamOpener,
        chunk: *const u8,
        chunk_len: usize,
        out_is_final: *mut u8,
    ) -> i32 {
        run_ffi_i32(|| {
            // SAFETY: Output/input ranges and alignment validated before writes.
            unsafe {
                let out_rng = opt_checked_range(out_is_final, 1)?;
                let op_rng = opt_checked_range(opener.cast::<AtomicStreamOpenerState>(), 1)?;
                let ch_rng = opt_checked_range(chunk, chunk_len)?;
                check_ranges_disjoint(&[out_rng], &[op_rng, ch_rng])?;
                check_ranges_disjoint(&[op_rng], &[ch_rng])?;

                if !out_is_final.is_null() {
                    *out_is_final = 0;
                }
                if opener.is_null() {
                    return Err(CTAI_ERR_NULL_POINTER);
                }
                let chunk_bytes = read_bytes(chunk, chunk_len)?;
                let state = &mut *opener.cast::<AtomicStreamOpenerState>();
                let is_final = state.push_chunk(chunk_bytes)?;
                if !out_is_final.is_null() {
                    *out_is_final = u8::from(is_final);
                }
            }
            Ok(())
        })
    }

    /// Verifies that the terminal `is_final == 1` chunk was authenticated and atomically commits
    /// all staged plaintext into `out_plaintext`.
    ///
    /// Calling before `is_final == 1`, after any error, or more than once returns
    /// `CTAI_ERR_STREAM_STATE_VIOLATION` and wipes all staged bytes. Callers MUST still free
    /// `opener` via `ctai_atomic_stream_opener_free`.
    ///
    /// # Safety
    /// `opener` and `out_plaintext` must be valid, non-null, and disjoint.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn ctai_atomic_stream_finish_and_commit(
        opener: *mut CtaiAtomicStreamOpener,
        out_plaintext: *mut CtaiBuffer,
    ) -> i32 {
        run_ffi_i32(|| {
            // SAFETY: Output/input ranges validated before writes.
            unsafe {
                let out_rng = checked_range(out_plaintext, 1)?;
                let op_rng = opt_checked_range(opener.cast::<AtomicStreamOpenerState>(), 1)?;
                check_ranges_disjoint(&[out_rng], &[op_rng])?;

                *out_plaintext = CtaiBuffer::empty();
                if opener.is_null() {
                    return Err(CTAI_ERR_NULL_POINTER);
                }
                let state = &mut *opener.cast::<AtomicStreamOpenerState>();
                let mut pt = state.finish_and_commit()?;
                let vec = core::mem::take(&mut *pt);
                *out_plaintext = CtaiBuffer::from_vec(vec);
            }
            Ok(())
        })
    }

    /// Aborts any uncommitted staging buffer (zeroizing memory) and frees a
    /// `CtaiAtomicStreamOpener` handle. Safe on `NULL`.
    ///
    /// # Safety
    /// `opener` must be `NULL` or a handle returned by `ctai_atomic_stream_opener_new_expanded`.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn ctai_atomic_stream_opener_free(opener: *mut CtaiAtomicStreamOpener) {
        let _ = panic::catch_unwind(AssertUnwindSafe(|| {
            if !opener.is_null() {
                // SAFETY: `opener` originated from `Box::into_raw(Box::new(AtomicStreamOpenerState))`.
                unsafe {
                    drop(Box::from_raw(opener.cast::<AtomicStreamOpenerState>()));
                }
            }
        }));
    }

    /// Fault-hardened verifier for attached or detached `0x03 = Signed` envelopes executing
    /// double-checked verification with non-trivial verification tokens against single-skip
    /// fault-injection attacks.
    ///
    /// # Safety
    /// Pointer arguments must satisfy the null, disjointness, and length contract in `ctai.h`.
    #[unsafe(no_mangle)]
    #[allow(clippy::too_many_arguments)]
    pub unsafe extern "C" fn ctai_verify_fault_hardened(
        suite_id: u16,
        policy: *const CtaiPolicy,
        sender_vk: *const u8,
        sender_vk_len: usize,
        envelope: *const u8,
        envelope_len: usize,
        detached_payload_opt: *const u8,
        detached_payload_len: usize,
        aad_opt: *const u8,
        aad_len: usize,
        out_payload: *mut CtaiBuffer,
    ) -> i32 {
        run_ffi_i32(|| {
            // SAFETY: Output/input ranges and alignment validated before writes.
            unsafe {
                let out_rng = opt_checked_range(out_payload, 1)?;
                let pol_rng = opt_checked_range(policy, 1)?;
                let vk_rng = opt_checked_range(sender_vk, sender_vk_len)?;
                let env_rng = opt_checked_range(envelope, envelope_len)?;
                let det_rng = opt_checked_range(detached_payload_opt, detached_payload_len)?;
                let aad_rng = opt_checked_range(aad_opt, aad_len)?;
                check_ranges_disjoint(&[out_rng], &[pol_rng, vk_rng, env_rng, det_rng, aad_rng])?;

                if !out_payload.is_null() {
                    *out_payload = CtaiBuffer::empty();
                }
                let pol = read_policy(policy)?;
                if !is_known_suite(suite_id) {
                    return Err(CTAI_ERR_INVALID_ARGUMENT);
                }
                let vk = read_required_bytes(sender_vk, sender_vk_len)?;
                let env = read_bytes(envelope, envelope_len)?;
                let detached = read_opt_bytes(detached_payload_opt, detached_payload_len)?;
                let aad = read_bytes(aad_opt, aad_len)?;
                let payload =
                    dispatch_verify_fault_hardened(suite_id, &pol, vk, env, detached, aad)?;
                if !out_payload.is_null() {
                    *out_payload = CtaiBuffer::from_vec(payload);
                }
            }
            Ok(())
        })
    }
}

pub use boundary::{
    ctai_atomic_stream_finish_and_commit, ctai_atomic_stream_opener_free,
    ctai_atomic_stream_opener_new_expanded, ctai_atomic_stream_push_chunk, ctai_buffer_free,
    ctai_context_encode_canonical, ctai_inspect_header, ctai_kem_key_expand,
    ctai_kem_key_expand_cached_matrix_a, ctai_kem_key_free, ctai_kem_keygen,
    ctai_merkle_batch_extract_proof, ctai_merkle_batch_free, ctai_merkle_batch_header,
    ctai_merkle_batch_leaf_count, ctai_merkle_sign_batch_prepared, ctai_merkle_verified_root_free,
    ctai_merkle_verify_header, ctai_merkle_verify_item_proof, ctai_multi_open,
    ctai_multi_open_expanded, ctai_multi_seal, ctai_multi_seal_prepared, ctai_open,
    ctai_open_authenticated_object_expanded, ctai_open_authenticated_object_expanded_with_receipt,
    ctai_open_batch_expanded, ctai_open_expanded, ctai_seal,
    ctai_seal_authenticated_object_prepared, ctai_seal_prepared, ctai_session_accept_expanded,
    ctai_session_activate_pq_rekey, ctai_session_apply_pq_rekey_expanded,
    ctai_session_cancel_pending_pq_rekey, ctai_session_channel_free, ctai_session_finish_initiator,
    ctai_session_frame_wire_len, ctai_session_info, ctai_session_initiate,
    ctai_session_initiate_pq_rekey, ctai_session_open_frame_into, ctai_session_pending_free,
    ctai_session_pending_rekey_free, ctai_session_seal_frame_into,
    ctai_session_set_key_phase_limit, ctai_sig_key_free, ctai_sig_key_prepare, ctai_sig_keygen,
    ctai_sign, ctai_sign_prepared, ctai_status_message, ctai_stream_opener_finish,
    ctai_stream_opener_free, ctai_stream_opener_new, ctai_stream_opener_new_expanded,
    ctai_stream_opener_open_chunk, ctai_stream_opener_open_chunk_into, ctai_stream_sealer_free,
    ctai_stream_sealer_new, ctai_stream_sealer_seal_chunk, ctai_stream_sealer_seal_chunk_into,
    ctai_verify, ctai_verify_batch, ctai_verify_fault_hardened, ctai_verify_ste_receipt,
    ctai_version,
};
