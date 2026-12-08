//! Stable C ABI edge crate for CTQC (`ctai-ffi`).
//!
//! Exports the C99/C++17 ABI declared in `bindings/c/ctai.h` as a `cdylib`, `staticlib`, and
//! `rlib`. All `unsafe` pointer dereferencing and raw allocation reconstruction is isolated to
//! the FFI boundary functions in this module; cryptographic dispatch and policy checks live in
//! `#[forbid(unsafe_code)]` Rust code.

mod dispatch;
mod stream;
mod types;

pub use types::{
    CTAI_ENV_MULTI_RECIP, CTAI_ENV_SIGNED, CTAI_ENV_SINGLE_RECIP, CTAI_ENV_STREAM_CHUNK,
    CTAI_ERR_AUTHENTICATION_FAILED, CTAI_ERR_ENTROPY_FAILURE, CTAI_ERR_FAULT_DETECTED,
    CTAI_ERR_INTERNAL_PANIC, CTAI_ERR_INVALID_ARGUMENT, CTAI_ERR_INVALID_KEY_LENGTH,
    CTAI_ERR_KEY_EPOCH_EXPIRED, CTAI_ERR_MALFORMED_HEADER, CTAI_ERR_NULL_POINTER,
    CTAI_ERR_POLICY_VIOLATION, CTAI_ERR_STREAM_STATE_VIOLATION, CTAI_FLAG_ATTACHED_SIG,
    CTAI_FLAG_DETACHED_SIG, CTAI_OK, CTAI_POLICY_CNSA2_STRICT_OPT_IN, CTAI_POLICY_INTEROP_XWING,
    CTAI_POLICY_SOVEREIGN_BALANCED_NON_MRAE, CTAI_POLICY_SOVEREIGN_MAX,
    CTAI_POLICY_SOVEREIGN_MAX_NON_LATTICE, CTAI_RECIPIENT_ANONYMOUS, CTAI_RECIPIENT_ROUTING_HINT,
    CTAI_SEED_BYTES, CTAI_SUITE_CNSA2_STRICT, CTAI_SUITE_DEFAULT, CTAI_SUITE_INTEROP_XWING,
    CTAI_SUITE_SOVEREIGN_BALANCED, CTAI_SUITE_SOVEREIGN_MAX_FRODO, CTAI_SUITE_SOVEREIGN_MAX_HQC,
    CtaiBuffer, CtaiByteSlice, CtaiHeaderInfo, CtaiPolicy, CtaiStreamOpener, CtaiStreamSealer,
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
        dispatch_kem_keygen, dispatch_multi_open, dispatch_multi_seal, dispatch_open,
        dispatch_seal, dispatch_sig_keygen, dispatch_sign, dispatch_stream_opener_new,
        dispatch_stream_sealer_new, dispatch_verify, inspect_header_impl, is_known_suite,
    };
    use crate::stream::{OpenerState, SealerState};
    use crate::types::{
        CTAI_ERR_AUTHENTICATION_FAILED, CTAI_ERR_ENTROPY_FAILURE, CTAI_ERR_FAULT_DETECTED,
        CTAI_ERR_INTERNAL_PANIC, CTAI_ERR_INVALID_ARGUMENT, CTAI_ERR_INVALID_KEY_LENGTH,
        CTAI_ERR_KEY_EPOCH_EXPIRED, CTAI_ERR_MALFORMED_HEADER, CTAI_ERR_NULL_POINTER,
        CTAI_ERR_POLICY_VIOLATION, CTAI_ERR_STREAM_STATE_VIOLATION, CTAI_OK, CTAI_SEED_BYTES,
        CtaiBuffer, CtaiByteSlice, CtaiHeaderInfo, CtaiPolicy, CtaiStreamOpener, CtaiStreamSealer,
        parse_policy, parse_recipient_mode, zeroize_full_vec,
    };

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
        if out.is_null() {
            return Err(CTAI_ERR_NULL_POINTER);
        }
        // SAFETY: Caller guarantees `out` is a valid aligned writable pointer to `CtaiBuffer`.
        unsafe {
            *out = CtaiBuffer::empty();
        }
        Ok(())
    }

    unsafe fn init_out_ptr<T>(out: *mut *mut T) -> Result<(), i32> {
        if out.is_null() {
            return Err(CTAI_ERR_NULL_POINTER);
        }
        // SAFETY: Caller guarantees `out` is a valid aligned writable pointer.
        unsafe {
            *out = ptr::null_mut();
        }
        Ok(())
    }

    unsafe fn read_policy(policy: *const CtaiPolicy) -> Result<MinimumPolicy, i32> {
        if policy.is_null() {
            return Err(CTAI_ERR_NULL_POINTER);
        }
        // SAFETY: Caller guarantees `policy` is a valid aligned readable pointer to `CtaiPolicy`.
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
        } else if len > isize::MAX as usize {
            Err(CTAI_ERR_INVALID_ARGUMENT)
        } else {
            // SAFETY: `ptr` is non-null and caller guarantees `len` readable bytes for `'a`.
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
            // SAFETY: Output buffer and sealer pointer are checked non-null before use.
            unsafe {
                init_out_buffer(out_chunk)?;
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
            // SAFETY: Output buffer and opener pointer are checked non-null before use.
            unsafe {
                init_out_buffer(out_plaintext)?;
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
            if opener.is_null() {
                return Err(CTAI_ERR_NULL_POINTER);
            }
            // SAFETY: `opener` is a valid aligned `OpenerState` allocation.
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
            if !out_info.is_null() {
                // SAFETY: Caller guarantees `out_info` is writable for `CtaiHeaderInfo`.
                unsafe {
                    *out_info = CtaiHeaderInfo::zeroed();
                }
            }
            if out_info.is_null() {
                return Err(CTAI_ERR_NULL_POINTER);
            }
            // SAFETY: `envelope` slice validated via `read_bytes`.
            let bytes = unsafe { read_bytes(envelope, envelope_len)? };
            let info = inspect_header_impl(bytes)?;
            // SAFETY: `out_info` was validated non-null above.
            unsafe {
                *out_info = info;
            }
            Ok(())
        })
    }
}

pub use boundary::{
    ctai_buffer_free, ctai_inspect_header, ctai_kem_keygen, ctai_multi_open, ctai_multi_seal,
    ctai_open, ctai_seal, ctai_sig_keygen, ctai_sign, ctai_status_message,
    ctai_stream_opener_finish, ctai_stream_opener_free, ctai_stream_opener_new,
    ctai_stream_opener_open_chunk, ctai_stream_sealer_free, ctai_stream_sealer_new,
    ctai_stream_sealer_seal_chunk, ctai_verify, ctai_version,
};
