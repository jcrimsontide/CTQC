//! WebAssembly (`wasm32-unknown-unknown`) edge crate for CTQC (`ctai-wasm`).
//!
//! Provides a zero-external-tooling C/WASM linear-memory ABI with full parity to `ctai-envelope`:
//! - Entropy bridge (`env.ctai_get_random`) feeding fork-safe per-draw dual-PRNG `CtaiDrbg`
//!   for all v1.0 operations (`0x01`–`0x04` and key generation) and buffered `CtaiFastDrbg`
//!   exclusively for v0.3 high-frequency operations (`0x05` / `0x07`)
//! - Cryptographically zeroizing heap deallocation (`ctai_wasm_dealloc_zeroize` / `ctai_wasm_free_buf`)
//! - Reusable 64 KiB scratch buffer and zero-allocation streaming (`*_into`) exports
//! - Cached expanded KEM and prepared signing key handles for amortized decapsulation/signing
//! - Key generation (`0x0101..0x0301`), single-recipient (`0x01`), multi-recipient (`0x02`),
//!   attached/detached signatures (`0x03`), stateful streaming (`0x04`), bidirectional session
//!   channels (`0x05`), Merkle-batched signatures (`0x07`), canonical `CTAI-CTX-v1` context
//!   encoding, misuse-resistant authenticated objects & third-party verifiable StE receipts,
//!   atomic complete-stream openers, fault-hardened verification, and header inspection.
//! - For workloads holding sensitive keys or staging large atomic streams, build with a pre-sized
//!   initial linear memory (for example `RUSTFLAGS="-C target-feature=+simd128 -C link-arg=--initial-memory=16777216"`)
//!   to avoid `memory.grow()` detaching backing `ArrayBuffer`s during active secret operations.

use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
#[cfg(any(target_arch = "wasm32", test))]
use std::collections::VecDeque;
use std::marker::PhantomData;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Arc;
#[cfg(not(target_arch = "wasm32"))]
use std::sync::{Mutex, MutexGuard};

use ctai_combiners::{
    ExpandedDecapsulationKey, PreparedSigningKey, keygen_from_seed, parse_encapsulation_key,
    parse_verifying_key, sig_keygen_from_seed,
};
use ctai_envelope::wire::{
    EnvelopeType, FLAG_SESSION_HANDSHAKE_ACK, MAGIC, MAX_HEADER_EXT_BYTES, MAX_RECIPIENTS,
    VERSION_V1, parse_header, parse_tlvs,
};
use ctai_envelope::{
    AtomicStreamOpener, BoundedMemorySink, EnvelopeSuite, ExpectedContext, MAX_MERKLE_BATCH_ITEMS,
    MAX_SESSION_KEY_PHASE_FRAMES, MIN_SESSION_KEY_PHASE_FRAMES, MerkleBatchResult,
    MerkleInclusionProof, PendingPqRekey, PendingSessionInitiator, RecipientMode,
    RequiredContextSchema, SESSION_ID_BYTES, SessionChannel, SteNonRepudiationReceipt,
    StreamOpener, StreamSealer, VerifiedMerkleRoot, open_authenticated_object_expanded,
    open_authenticated_object_expanded_with_receipt, open_envelope, open_envelope_expanded,
    open_multi_recipient, open_multi_recipient_expanded, seal_authenticated_object_prepared,
    seal_envelope, seal_envelope_prepared, seal_multi_recipient, seal_multi_recipient_prepared,
    sign_envelope, sign_envelope_prepared, sign_merkle_batch_prepared, verify_merkle_batch_header,
    verify_merkle_item_proof, verify_signed_envelope, verify_signed_envelope_fault_hardened,
    verify_ste_receipt,
};
use ctai_primitives::drbg::{CtaiDrbg, CtaiFastDrbg, CtaiRng, EntropySource};
use ctai_primitives::{
    Cnsa2Strict, CtaiError, CtaiInteropXWing, CtaiSovereignBalanced, CtaiSovereignMaxFrodo,
    CtaiSovereignMaxHqc, CtaiSovereignStreamAegis, CtaiSovereignTurboMrae,
    CtaiSovereignTurboSwMrae, DecapsulationSeed, EncapsulationKey, MinimumPolicy, SigningSeed,
    SuiteId,
};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// Success status code (`CTAI_OK`).
pub const CTAI_OK: i32 = 0;
/// Authentication or verification failure (`CTAI_ERR_AUTHENTICATION_FAILED`).
pub const CTAI_ERR_AUTHENTICATION_FAILED: i32 = -1;
/// Security policy violation (`CTAI_ERR_POLICY_VIOLATION`).
pub const CTAI_ERR_POLICY_VIOLATION: i32 = -2;
/// Retired or mismatched key epoch (`CTAI_ERR_KEY_EPOCH_EXPIRED`).
pub const CTAI_ERR_KEY_EPOCH_EXPIRED: i32 = -3;
/// Malformed wire header, framing, or unsupported version (`CTAI_ERR_MALFORMED_HEADER`).
pub const CTAI_ERR_MALFORMED_HEADER: i32 = -4;
/// Invalid key or ciphertext component byte length (`CTAI_ERR_INVALID_KEY_LENGTH`).
pub const CTAI_ERR_INVALID_KEY_LENGTH: i32 = -5;
/// Streaming sequence, handle, or finalization state violation (`CTAI_ERR_STREAM_STATE_VIOLATION`).
pub const CTAI_ERR_STREAM_STATE_VIOLATION: i32 = -6;
/// Host CSPRNG or DRBG entropy failure (`CTAI_ERR_ENTROPY_FAILURE`).
pub const CTAI_ERR_ENTROPY_FAILURE: i32 = -7;
/// Computational fault detected in verify-after-sign (`CTAI_ERR_FAULT_DETECTED`).
pub const CTAI_ERR_FAULT_DETECTED: i32 = -8;
/// Unexpected NULL pointer at ABI boundary (`CTAI_ERR_NULL_POINTER`).
pub const CTAI_ERR_NULL_POINTER: i32 = -9;
/// Invalid suite, policy preset, mode, or ABI argument (`CTAI_ERR_INVALID_ARGUMENT`).
pub const CTAI_ERR_INVALID_ARGUMENT: i32 = -10;
/// Caught unwind panic (`CTAI_ERR_INTERNAL_PANIC`).
pub const CTAI_ERR_INTERNAL_PANIC: i32 = -11;
/// Caller-provided output buffer is too small (`CTAI_ERR_BUFFER_TOO_SMALL`).
pub const CTAI_ERR_BUFFER_TOO_SMALL: i32 = -12;

/// Custom canonical application context schema (`CTAI_CTX_SCHEMA_CUSTOM`).
pub const CTAI_CTX_SCHEMA_CUSTOM: u32 = 0;
/// Standard enterprise object-storage canonical context schema v1 (`CTAI_CTX_SCHEMA_STANDARD_OBJECT_V1`).
pub const CTAI_CTX_SCHEMA_STANDARD_OBJECT_V1: u32 = 1;
/// Standard enterprise RPC canonical context schema v1 (`CTAI_CTX_SCHEMA_STANDARD_RPC_V1`).
pub const CTAI_CTX_SCHEMA_STANDARD_RPC_V1: u32 = 2;
/// Default maximum staged plaintext budget (`64 MiB`) for atomic complete-stream openers.
pub const CTAI_DEFAULT_ATOMIC_STREAM_MAX_BYTES: usize = 64 * 1024 * 1024;

const SEED_BYTES: usize = 64;
const SCRATCH_BYTES: usize = 65_536;
const MAX_MERKLE_BATCH_AGGREGATE_BYTES: usize = 256 * 1024 * 1024;
const MAX_ATOMIC_STREAM_MAX_BYTES: usize = 256 * 1024 * 1024;
const STREAM_CHUNK_ID_BYTES: usize = 16;
const SESSION_SERVER_FINISH_BYTES: usize = 16 + SESSION_ID_BYTES + 32 + 32;
const PKG_VERSION_BYTES: &[u8] = env!("CARGO_PKG_VERSION").as_bytes();

#[cfg(target_arch = "wasm32")]
#[allow(unsafe_code)]
#[link(wasm_import_module = "env")]
unsafe extern "C" {
    fn ctai_get_random(ptr: *mut u8, len: usize) -> i32;
}

/// WebAssembly host entropy adapter calling `env.ctai_get_random(ptr, len)` on `wasm32`,
/// failing closed on non-test native targets and using a test-only fallback under `cfg(test)`.
#[derive(Debug, Default, Clone, Copy)]
pub struct WasmEntropy;

#[cfg(target_arch = "wasm32")]
impl EntropySource for WasmEntropy {
    #[allow(unsafe_code)]
    fn fill_entropy(&mut self, dest: &mut [u8]) -> Result<(), CtaiError> {
        if dest.is_empty() {
            return Ok(());
        }
        // SAFETY: `dest` is a live mutable byte slice of length `dest.len()` inside WASM linear memory.
        let rc = unsafe { ctai_get_random(dest.as_mut_ptr(), dest.len()) };
        if rc == 0 {
            Ok(())
        } else {
            Err(CtaiError::EntropyFailure)
        }
    }
}

#[cfg(all(not(target_arch = "wasm32"), test))]
impl EntropySource for WasmEntropy {
    fn fill_entropy(&mut self, dest: &mut [u8]) -> Result<(), CtaiError> {
        use std::collections::hash_map::RandomState;
        use std::hash::BuildHasher;
        use std::sync::atomic::{AtomicU64, Ordering};

        static NATIVE_COUNTER: AtomicU64 = AtomicU64::new(1);

        if dest.is_empty() {
            return Ok(());
        }
        let seq = NATIVE_COUNTER.fetch_add(1, Ordering::Relaxed);
        let rs1 = RandomState::new();
        let rs2 = RandomState::new();
        let h1 = rs1.hash_one(seq);
        let h2 = rs2.hash_one(seq ^ 0x9E37_79B9_7F4A_7C15);

        let mut xof = ctai_primitives::hash::Shake256Hasher::new();
        xof.update(b"CTAI-WASM-NATIVE-TEST-ENTROPY-v1");
        xof.update(&seq.to_le_bytes());
        xof.update(&h1.to_le_bytes());
        xof.update(&h2.to_le_bytes());
        xof.finalize_xof(dest);
        Ok(())
    }
}

#[cfg(all(not(target_arch = "wasm32"), not(test)))]
impl EntropySource for WasmEntropy {
    fn fill_entropy(&mut self, _dest: &mut [u8]) -> Result<(), CtaiError> {
        Err(CtaiError::EntropyFailure)
    }
}

thread_local! {
    static WASM_V1_DRBG: RefCell<Option<CtaiDrbg<WasmEntropy>>> = const { RefCell::new(None) };
    static WASM_FAST_DRBG: RefCell<Option<CtaiFastDrbg<WasmEntropy>>> =
        const { RefCell::new(None) };
}

fn with_v1_drbg<T>(f: impl FnOnce(&mut CtaiDrbg<WasmEntropy>) -> Result<T, i32>) -> Result<T, i32> {
    WASM_V1_DRBG.with(|cell| {
        let mut guard = cell
            .try_borrow_mut()
            .map_err(|_| CTAI_ERR_INVALID_ARGUMENT)?;
        if guard.is_none() {
            *guard = Some(CtaiDrbg::new_from_entropy(WasmEntropy).map_err(error_to_code)?);
        }
        let rng = guard.as_mut().ok_or(CTAI_ERR_INVALID_ARGUMENT)?;
        f(rng)
    })
}

fn with_fast_drbg<T>(
    f: impl FnOnce(&mut CtaiFastDrbg<WasmEntropy>) -> Result<T, i32>,
) -> Result<T, i32> {
    WASM_FAST_DRBG.with(|cell| {
        let mut guard = cell
            .try_borrow_mut()
            .map_err(|_| CTAI_ERR_INVALID_ARGUMENT)?;
        if guard.is_none() {
            *guard = Some(CtaiFastDrbg::new_from_entropy(WasmEntropy).map_err(error_to_code)?);
        }
        let rng = guard.as_mut().ok_or(CTAI_ERR_INVALID_ARGUMENT)?;
        f(rng)
    })
}

struct ScratchStorage {
    ptr: Cell<*mut u8>,
}

impl ScratchStorage {
    const fn new() -> Self {
        Self {
            ptr: Cell::new(core::ptr::null_mut()),
        }
    }

    fn ptr(&self) -> *mut u8 {
        let p = self.ptr.get();
        if !p.is_null() {
            return p;
        }
        let allocated = alloc_boxed_slice(SCRATCH_BYTES);
        self.ptr.set(allocated);
        allocated
    }

    #[allow(unsafe_code)]
    fn zeroize(&self) {
        let p = self.ptr.get();
        if !p.is_null() {
            // SAFETY: `p` came from `alloc_boxed_slice(SCRATCH_BYTES)` and stays live until `Drop`.
            let slice = unsafe { core::slice::from_raw_parts_mut(p, SCRATCH_BYTES) };
            slice.zeroize();
        }
    }
}

impl Drop for ScratchStorage {
    fn drop(&mut self) {
        let p = self.ptr.replace(core::ptr::null_mut());
        dealloc_boxed_slice_zeroize(p, SCRATCH_BYTES);
    }
}

thread_local! {
    static SCRATCH: ScratchStorage = const { ScratchStorage::new() };
}

const fn error_to_code(err: CtaiError) -> i32 {
    match err {
        CtaiError::AuthenticationFailed => CTAI_ERR_AUTHENTICATION_FAILED,
        CtaiError::PolicyViolation => CTAI_ERR_POLICY_VIOLATION,
        CtaiError::KeyEpochExpired => CTAI_ERR_KEY_EPOCH_EXPIRED,
        CtaiError::MalformedHeader | CtaiError::UnsupportedVersion => CTAI_ERR_MALFORMED_HEADER,
        CtaiError::InvalidKeyLength => CTAI_ERR_INVALID_KEY_LENGTH,
        CtaiError::StreamStateViolation => CTAI_ERR_STREAM_STATE_VIOLATION,
        CtaiError::EntropyFailure => CTAI_ERR_ENTROPY_FAILURE,
        CtaiError::FaultDetected => CTAI_ERR_FAULT_DETECTED,
    }
}

fn build_policy(preset: u32, min_epoch: u32, req_sig: u8) -> Result<MinimumPolicy, i32> {
    let exp = ctai_primitives::ExperimentalSuiteAccess::acknowledge_non_v1_profile();
    let pol = match preset {
        0 => MinimumPolicy::sovereign_max(min_epoch, &exp),
        1 => MinimumPolicy::sovereign_max_non_lattice(min_epoch, &exp),
        2 => MinimumPolicy::interop_xwing(min_epoch, &exp),
        3 => MinimumPolicy::cnsa2_strict_opt_in(min_epoch, &exp),
        4 => MinimumPolicy::sovereign_max(min_epoch, &exp)
            .with_min_pq_sig_families(1)
            .with_require_mrae(false),
        5 => MinimumPolicy::sovereign_stream_hft(min_epoch, &exp),
        6 => MinimumPolicy::production_v1_sovereign(min_epoch),
        7 => MinimumPolicy::production_v1_compact(min_epoch),
        8 => MinimumPolicy::production_v1_any(min_epoch),
        _ => return Err(CTAI_ERR_INVALID_ARGUMENT),
    };
    Ok(pol.with_require_sender_signature(req_sig != 0))
}

const fn parse_recipient_mode(mode: u32) -> Result<RecipientMode, i32> {
    match mode {
        0 => Ok(RecipientMode::RoutingHint),
        1 => Ok(RecipientMode::Anonymous),
        _ => Err(CTAI_ERR_INVALID_ARGUMENT),
    }
}

macro_rules! dispatch_suite {
    ($suite_id:expr, $op:ident $(, $arg:expr)* $(,)?) => {{
        match $suite_id {
            0x0101 => $op::<CtaiSovereignMaxHqc>($($arg),*),
            0x0102 => $op::<CtaiSovereignMaxFrodo>($($arg),*),
            0x0103 => $op::<CtaiSovereignBalanced>($($arg),*),
            0x0112 => $op::<CtaiSovereignTurboMrae>($($arg),*),
            0x0113 => $op::<CtaiSovereignTurboSwMrae>($($arg),*),
            0x0114 => $op::<CtaiSovereignStreamAegis>($($arg),*),
            0x0201 => $op::<CtaiInteropXWing>($($arg),*),
            0x0301 => $op::<Cnsa2Strict>($($arg),*),
            _ => Err(CTAI_ERR_INVALID_ARGUMENT),
        }
    }};
}

fn run_ffi<F>(f: F) -> i32
where
    F: FnOnce() -> Result<(), i32>,
{
    match catch_unwind(AssertUnwindSafe(f)) {
        Ok(Ok(())) => CTAI_OK,
        Ok(Err(code)) => code,
        Err(_) => CTAI_ERR_INTERNAL_PANIC,
    }
}

#[allow(unsafe_code)]
fn read_slice<'a>(ptr: *const u8, len: usize) -> Result<&'a [u8], i32> {
    if len == 0 {
        return Ok(&[]);
    }
    if ptr.is_null() {
        return Err(CTAI_ERR_NULL_POINTER);
    }
    if len > isize::MAX as usize || (ptr as usize).checked_add(len).is_none() {
        return Err(CTAI_ERR_INVALID_ARGUMENT);
    }
    // SAFETY: Caller guarantees `[ptr .. ptr + len)` is valid readable WASM/host memory for this call.
    Ok(unsafe { core::slice::from_raw_parts(ptr, len) })
}

#[allow(unsafe_code)]
fn read_mut_slice<'a>(ptr: *mut u8, len: usize) -> Result<&'a mut [u8], i32> {
    if len == 0 {
        return Ok(&mut []);
    }
    if ptr.is_null() {
        return Err(CTAI_ERR_NULL_POINTER);
    }
    if len > isize::MAX as usize || (ptr as usize).checked_add(len).is_none() {
        return Err(CTAI_ERR_INVALID_ARGUMENT);
    }
    // SAFETY: Caller guarantees `[ptr .. ptr + len)` is valid writable memory disjoint from other slices.
    Ok(unsafe { core::slice::from_raw_parts_mut(ptr, len) })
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
    if (out_len_slot as usize).checked_add(len_size).is_none() {
        return Err(CTAI_ERR_INVALID_ARGUMENT);
    }
    if ranges_overlap(in_ptr as usize, in_len, out_ptr as usize, out_cap)
        || ranges_overlap(in_ptr as usize, in_len, out_len_slot as usize, len_size)
        || ranges_overlap(out_ptr as usize, out_cap, out_len_slot as usize, len_size)
    {
        return Err(CTAI_ERR_INVALID_ARGUMENT);
    }
    Ok(())
}

#[allow(unsafe_code)]
fn read_opt_slice<'a>(ptr: *const u8, len: usize) -> Result<Option<&'a [u8]>, i32> {
    if ptr.is_null() {
        if len == 0 {
            Ok(None)
        } else {
            Err(CTAI_ERR_NULL_POINTER)
        }
    } else if len > isize::MAX as usize || (ptr as usize).checked_add(len).is_none() {
        Err(CTAI_ERR_INVALID_ARGUMENT)
    } else if len == 0 {
        Ok(Some(&[]))
    } else {
        // SAFETY: `ptr` is non-null and caller guarantees `[ptr .. ptr + len)` is valid for this call.
        Ok(Some(unsafe { core::slice::from_raw_parts(ptr, len) }))
    }
}

#[allow(unsafe_code)]
fn read_seed_64(ptr: *const u8) -> Result<Zeroizing<[u8; SEED_BYTES]>, i32> {
    if ptr.is_null() {
        return Err(CTAI_ERR_NULL_POINTER);
    }
    // SAFETY: Caller guarantees `ptr` points to 64 readable bytes.
    let slice = unsafe { core::slice::from_raw_parts(ptr, SEED_BYTES) };
    let mut out = Zeroizing::new([0u8; SEED_BYTES]);
    out.copy_from_slice(slice);
    Ok(out)
}

#[allow(unsafe_code)]
fn read_opt_seed_64(ptr: *const u8) -> Result<Option<Zeroizing<[u8; SEED_BYTES]>>, i32> {
    if ptr.is_null() {
        Ok(None)
    } else {
        read_seed_64(ptr).map(Some)
    }
}

#[allow(unsafe_code)]
fn write_seed_64(ptr: *mut u8, seed: &[u8; SEED_BYTES]) -> Result<(), i32> {
    if ptr.is_null() {
        return Err(CTAI_ERR_NULL_POINTER);
    }
    // SAFETY: Caller guarantees `ptr` points to 64 writable bytes.
    let dst = unsafe { core::slice::from_raw_parts_mut(ptr, SEED_BYTES) };
    dst.copy_from_slice(seed);
    Ok(())
}

#[allow(unsafe_code)]
fn write_slot<T: Copy>(slot: *mut T, value: T) -> Result<(), i32> {
    if slot.is_null() {
        return Err(CTAI_ERR_NULL_POINTER);
    }
    // SAFETY: Caller guarantees `slot` is non-null and writable for `T`.
    unsafe {
        core::ptr::write_unaligned(slot, value);
    }
    Ok(())
}

#[allow(unsafe_code)]
fn clear_opt_slot<T: Copy + Default>(slot: *mut T) {
    if !slot.is_null() {
        // SAFETY: Caller guarantees non-null `slot` is writable for `T`.
        unsafe {
            core::ptr::write_unaligned(slot, T::default());
        }
    }
}

fn clear_out_slots(out_ptr_slot: *mut usize, out_len_slot: *mut usize) {
    clear_opt_slot(out_ptr_slot);
    clear_opt_slot(out_len_slot);
}

#[allow(unsafe_code)]
fn clear_opt_seed_64(ptr: *mut u8) {
    if !ptr.is_null() {
        // SAFETY: Caller guarantees non-null `ptr` is writable for `SEED_BYTES` (64) bytes.
        let dst = unsafe { core::slice::from_raw_parts_mut(ptr, SEED_BYTES) };
        dst.zeroize();
    }
}

fn opt_out_range<T>(ptr: *mut T, count: usize) -> (usize, usize) {
    if ptr.is_null() {
        (0, 0)
    } else {
        (
            ptr as usize,
            count.saturating_mul(core::mem::size_of::<T>()),
        )
    }
}

fn check_distinct_out_ranges(ranges: &[(usize, usize)]) -> Result<(), i32> {
    for (i, &(a_start, a_len)) in ranges.iter().enumerate() {
        if a_start == 0 || a_len == 0 {
            continue;
        }
        if a_start.checked_add(a_len).is_none() {
            return Err(CTAI_ERR_INVALID_ARGUMENT);
        }
        if let Some(rest) = ranges.get(i.saturating_add(1)..) {
            for &(b_start, b_len) in rest {
                if b_start == 0 || b_len == 0 {
                    continue;
                }
                if b_start.checked_add(b_len).is_none()
                    || ranges_overlap(a_start, a_len, b_start, b_len)
                {
                    return Err(CTAI_ERR_INVALID_ARGUMENT);
                }
            }
        }
    }
    Ok(())
}

fn require_out_slots(out_ptr_slot: *mut usize, out_len_slot: *mut usize) -> Result<(), i32> {
    if out_ptr_slot.is_null() || out_len_slot.is_null() {
        return Err(CTAI_ERR_NULL_POINTER);
    }
    check_distinct_out_ranges(&[
        opt_out_range(out_ptr_slot, 1),
        opt_out_range(out_len_slot, 1),
    ])
}

fn prepare_out_slots(out_ptr_slot: *mut usize, out_len_slot: *mut usize) -> Result<(), i32> {
    check_distinct_out_ranges(&[
        opt_out_range(out_ptr_slot, 1),
        opt_out_range(out_len_slot, 1),
    ])?;
    clear_out_slots(out_ptr_slot, out_len_slot);
    require_out_slots(out_ptr_slot, out_len_slot)
}

fn prepare_opt_out_slots(out_ptr_slot: *mut usize, out_len_slot: *mut usize) -> Result<(), i32> {
    check_distinct_out_ranges(&[
        opt_out_range(out_ptr_slot, 1),
        opt_out_range(out_len_slot, 1),
    ])?;
    clear_out_slots(out_ptr_slot, out_len_slot);
    if out_ptr_slot.is_null() != out_len_slot.is_null() {
        return Err(CTAI_ERR_NULL_POINTER);
    }
    Ok(())
}

fn alloc_boxed_slice(len: usize) -> *mut u8 {
    if len == 0 || len > isize::MAX as usize {
        return core::ptr::null_mut();
    }
    let mut vec = Vec::new();
    if vec.try_reserve_exact(len).is_err() {
        return core::ptr::null_mut();
    }
    vec.resize(len, 0u8);
    let boxed: Box<[u8]> = vec.into_boxed_slice();
    Box::into_raw(boxed) as *mut u8
}

#[allow(unsafe_code)]
fn dealloc_boxed_slice_zeroize(ptr: *mut u8, len: usize) {
    if ptr.is_null() || len == 0 {
        return;
    }
    let slice_ptr = core::ptr::slice_from_raw_parts_mut(ptr, len);
    // SAFETY: `ptr`/`len` came from `alloc_boxed_slice` or `write_out_zeroizing` via `Box::into_raw`.
    let mut boxed: Box<[u8]> = unsafe { Box::from_raw(slice_ptr) };
    boxed.zeroize();
}

fn zeroize_full_vec(v: &mut Vec<u8>) {
    let cap = v.capacity();
    if cap > 0 {
        v.resize(cap, 0);
        v.as_mut_slice().zeroize();
    }
    v.clear();
}

fn write_out_zeroizing(
    mut buf: Zeroizing<Vec<u8>>,
    out_ptr_slot: *mut usize,
    out_len_slot: *mut usize,
) -> Result<(), i32> {
    if let Err(code) = require_out_slots(out_ptr_slot, out_len_slot) {
        zeroize_full_vec(&mut buf);
        return Err(code);
    }
    let len = buf.len();
    if len == 0 {
        zeroize_full_vec(&mut buf);
        write_slot(out_ptr_slot, 0)?;
        write_slot(out_len_slot, 0)?;
        return Ok(());
    }
    if len > isize::MAX as usize {
        zeroize_full_vec(&mut buf);
        return Err(CTAI_ERR_INVALID_ARGUMENT);
    }

    let mut exact = Vec::new();
    if exact.try_reserve_exact(len).is_err() {
        zeroize_full_vec(&mut buf);
        return Err(CTAI_ERR_INVALID_ARGUMENT);
    }
    exact.resize(len, 0u8);
    let mut boxed: Box<[u8]> = exact.into_boxed_slice();
    boxed.copy_from_slice(&buf);
    zeroize_full_vec(&mut buf);
    drop(buf);

    let raw_ptr = Box::into_raw(boxed) as *mut u8 as usize;
    if let Err(code) = write_slot(out_ptr_slot, raw_ptr) {
        dealloc_boxed_slice_zeroize(raw_ptr as *mut u8, len);
        clear_out_slots(out_ptr_slot, out_len_slot);
        return Err(code);
    }
    if let Err(code) = write_slot(out_len_slot, len) {
        dealloc_boxed_slice_zeroize(raw_ptr as *mut u8, len);
        clear_out_slots(out_ptr_slot, out_len_slot);
        return Err(code);
    }
    Ok(())
}

fn write_out_vec(
    vec: Vec<u8>,
    out_ptr_slot: *mut usize,
    out_len_slot: *mut usize,
) -> Result<(), i32> {
    write_out_zeroizing(Zeroizing::new(vec), out_ptr_slot, out_len_slot)
}

// ---------------------------------------------------------------------------
// Generic suite-dispatched implementations
// ---------------------------------------------------------------------------

fn kem_keygen_impl<S: EnvelopeSuite>(
    epoch: u32,
    out_seed_ptr: *mut u8,
    out_ek_ptr_slot: *mut usize,
    out_ek_len_slot: *mut usize,
) -> Result<(), i32> {
    if out_seed_ptr.is_null() {
        return Err(CTAI_ERR_NULL_POINTER);
    }
    require_out_slots(out_ek_ptr_slot, out_ek_len_slot)?;

    let seed = with_v1_drbg(|rng| {
        let mut s = Zeroizing::new([0u8; SEED_BYTES]);
        rng.fill_bytes(&mut *s).map_err(error_to_code)?;
        Ok(s)
    })?;

    let sk = DecapsulationSeed::<S>::from_seed(*seed, epoch);
    let ek = keygen_from_seed(&sk).map_err(error_to_code)?;
    let ek_wire = ek.as_wire_bytes().to_vec();

    write_out_vec(ek_wire, out_ek_ptr_slot, out_ek_len_slot)?;
    write_seed_64(out_seed_ptr, &seed)?;
    Ok(())
}

fn sig_keygen_impl<S: EnvelopeSuite>(
    epoch: u32,
    out_seed_ptr: *mut u8,
    out_vk_ptr_slot: *mut usize,
    out_vk_len_slot: *mut usize,
) -> Result<(), i32> {
    if out_seed_ptr.is_null() {
        return Err(CTAI_ERR_NULL_POINTER);
    }
    require_out_slots(out_vk_ptr_slot, out_vk_len_slot)?;

    let seed = with_v1_drbg(|rng| {
        let mut s = Zeroizing::new([0u8; SEED_BYTES]);
        rng.fill_bytes(&mut *s).map_err(error_to_code)?;
        Ok(s)
    })?;

    let sk = SigningSeed::<S>::from_seed(*seed, epoch);
    let vk = sig_keygen_from_seed(&sk).map_err(error_to_code)?;
    let vk_wire = vk.as_wire_bytes().to_vec();

    write_out_vec(vk_wire, out_vk_ptr_slot, out_vk_len_slot)?;
    write_seed_64(out_seed_ptr, &seed)?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn seal_impl<S: EnvelopeSuite>(
    policy: &MinimumPolicy,
    recip_ek_bytes: &[u8],
    sender_seed: Option<Zeroizing<[u8; SEED_BYTES]>>,
    sender_epoch: u32,
    pt: &[u8],
    aad: &[u8],
    out_ptr_slot: *mut usize,
    out_len_slot: *mut usize,
) -> Result<(), i32> {
    require_out_slots(out_ptr_slot, out_len_slot)?;
    let recip_ek = parse_encapsulation_key::<S>(recip_ek_bytes).map_err(error_to_code)?;
    let sender_sk = sender_seed.map(|s| SigningSeed::<S>::from_seed(*s, sender_epoch));

    let env = with_v1_drbg(|rng| {
        seal_envelope(rng, &recip_ek, sender_sk.as_ref(), pt, aad, policy).map_err(error_to_code)
    })?;
    write_out_vec(env, out_ptr_slot, out_len_slot)
}

#[allow(clippy::too_many_arguments)]
fn open_impl<S: EnvelopeSuite>(
    policy: &MinimumPolicy,
    recip_seed: Zeroizing<[u8; SEED_BYTES]>,
    recip_epoch: u32,
    exp_vk_bytes: Option<&[u8]>,
    env: &[u8],
    aad: &[u8],
    out_ptr_slot: *mut usize,
    out_len_slot: *mut usize,
) -> Result<(), i32> {
    require_out_slots(out_ptr_slot, out_len_slot)?;
    let recip_sk = DecapsulationSeed::<S>::from_seed(*recip_seed, recip_epoch);
    let exp_vk = match exp_vk_bytes {
        Some(bytes) => Some(parse_verifying_key::<S>(bytes).map_err(error_to_code)?),
        None => None,
    };

    let pt = open_envelope(&recip_sk, exp_vk.as_ref(), env, aad, policy).map_err(error_to_code)?;
    write_out_zeroizing(pt, out_ptr_slot, out_len_slot)
}

fn read_u32_le_cursor(cursor: &mut &[u8]) -> Result<u32, i32> {
    if cursor.len() < 4 {
        return Err(CTAI_ERR_INVALID_ARGUMENT);
    }
    let (head, tail) = cursor.split_at(4);
    *cursor = tail;
    let arr: [u8; 4] = head.try_into().map_err(|_| CTAI_ERR_INVALID_ARGUMENT)?;
    Ok(u32::from_le_bytes(arr))
}

fn unpack_recipient_eks<S: EnvelopeSuite>(packed: &[u8]) -> Result<Vec<EncapsulationKey<S>>, i32> {
    let mut cursor = packed;
    let count =
        usize::try_from(read_u32_le_cursor(&mut cursor)?).map_err(|_| CTAI_ERR_INVALID_ARGUMENT)?;
    if count == 0 || count > MAX_RECIPIENTS {
        return Err(CTAI_ERR_MALFORMED_HEADER);
    }

    let mut eks = Vec::with_capacity(count);
    for _ in 0..count {
        let len = usize::try_from(read_u32_le_cursor(&mut cursor)?)
            .map_err(|_| CTAI_ERR_INVALID_ARGUMENT)?;
        if cursor.len() < len {
            return Err(CTAI_ERR_INVALID_ARGUMENT);
        }
        let (ek_bytes, tail) = cursor.split_at(len);
        cursor = tail;
        let ek = parse_encapsulation_key::<S>(ek_bytes).map_err(error_to_code)?;
        eks.push(ek);
    }
    if !cursor.is_empty() {
        return Err(CTAI_ERR_INVALID_ARGUMENT);
    }
    Ok(eks)
}

#[allow(clippy::too_many_arguments)]
fn multi_seal_impl<S: EnvelopeSuite>(
    policy: &MinimumPolicy,
    recip_eks_packed: &[u8],
    mode: RecipientMode,
    sender_seed: Option<Zeroizing<[u8; SEED_BYTES]>>,
    sender_epoch: u32,
    pt: &[u8],
    aad: &[u8],
    out_ptr_slot: *mut usize,
    out_len_slot: *mut usize,
) -> Result<(), i32> {
    require_out_slots(out_ptr_slot, out_len_slot)?;
    let eks = unpack_recipient_eks::<S>(recip_eks_packed)?;
    let ek_refs: Vec<&EncapsulationKey<S>> = eks.iter().collect();
    let sender_sk = sender_seed.map(|s| SigningSeed::<S>::from_seed(*s, sender_epoch));

    let env = with_v1_drbg(|rng| {
        seal_multi_recipient(rng, &ek_refs, mode, sender_sk.as_ref(), pt, aad, policy)
            .map_err(error_to_code)
    })?;
    write_out_vec(env, out_ptr_slot, out_len_slot)
}

#[allow(clippy::too_many_arguments)]
fn multi_open_impl<S: EnvelopeSuite>(
    policy: &MinimumPolicy,
    recip_seed: Zeroizing<[u8; SEED_BYTES]>,
    recip_epoch: u32,
    exp_vk_bytes: Option<&[u8]>,
    env: &[u8],
    aad: &[u8],
    out_ptr_slot: *mut usize,
    out_len_slot: *mut usize,
) -> Result<(), i32> {
    require_out_slots(out_ptr_slot, out_len_slot)?;
    let recip_sk = DecapsulationSeed::<S>::from_seed(*recip_seed, recip_epoch);
    let exp_vk = match exp_vk_bytes {
        Some(bytes) => Some(parse_verifying_key::<S>(bytes).map_err(error_to_code)?),
        None => None,
    };

    let pt = open_multi_recipient(&recip_sk, exp_vk.as_ref(), env, aad, policy)
        .map_err(error_to_code)?;
    write_out_zeroizing(pt, out_ptr_slot, out_len_slot)
}

#[allow(clippy::too_many_arguments)]
fn sign_impl<S: EnvelopeSuite>(
    policy: &MinimumPolicy,
    sender_seed: Zeroizing<[u8; SEED_BYTES]>,
    sender_epoch: u32,
    msg: &[u8],
    aad: &[u8],
    detached: bool,
    out_ptr_slot: *mut usize,
    out_len_slot: *mut usize,
) -> Result<(), i32> {
    require_out_slots(out_ptr_slot, out_len_slot)?;
    let sender_sk = SigningSeed::<S>::from_seed(*sender_seed, sender_epoch);
    let env = with_v1_drbg(|rng| {
        sign_envelope(rng, &sender_sk, msg, aad, detached, policy).map_err(error_to_code)
    })?;
    write_out_vec(env, out_ptr_slot, out_len_slot)
}

#[allow(clippy::too_many_arguments)]
fn verify_impl<S: EnvelopeSuite>(
    policy: &MinimumPolicy,
    sender_vk_bytes: &[u8],
    env: &[u8],
    detached_msg: Option<&[u8]>,
    aad: &[u8],
    out_ptr_slot: *mut usize,
    out_len_slot: *mut usize,
) -> Result<(), i32> {
    let want_out = match (out_ptr_slot.is_null(), out_len_slot.is_null()) {
        (true, true) => false,
        (false, false) => true,
        _ => return Err(CTAI_ERR_NULL_POINTER),
    };
    let sender_vk = parse_verifying_key::<S>(sender_vk_bytes).map_err(error_to_code)?;
    let msg = verify_signed_envelope(&sender_vk, env, detached_msg, aad, policy)
        .map_err(error_to_code)?;
    if want_out {
        write_out_vec(msg, out_ptr_slot, out_len_slot)?;
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Cached Expanded KEM Keys & Prepared Signing Keys
// ---------------------------------------------------------------------------

#[derive(Clone)]
enum ExpandedKemState {
    Hqc(Arc<ExpandedDecapsulationKey<CtaiSovereignMaxHqc>>),
    Frodo(Arc<ExpandedDecapsulationKey<CtaiSovereignMaxFrodo>>),
    Balanced(Arc<ExpandedDecapsulationKey<CtaiSovereignBalanced>>),
    TurboMrae(Arc<ExpandedDecapsulationKey<CtaiSovereignTurboMrae>>),
    TurboSwMrae(Arc<ExpandedDecapsulationKey<CtaiSovereignTurboSwMrae>>),
    StreamAegis(Arc<ExpandedDecapsulationKey<CtaiSovereignStreamAegis>>),
    XWing(Arc<ExpandedDecapsulationKey<CtaiInteropXWing>>),
    Cnsa2(Arc<ExpandedDecapsulationKey<Cnsa2Strict>>),
}

impl ExpandedKemState {
    fn new(
        suite_id: u16,
        seed: &Zeroizing<[u8; SEED_BYTES]>,
        epoch: u32,
        cache_matrix_a: bool,
    ) -> Result<Self, i32> {
        match suite_id {
            0x0101 => {
                let sk = DecapsulationSeed::<CtaiSovereignMaxHqc>::from_seed(**seed, epoch);
                let dk = ExpandedDecapsulationKey::from_seed(&sk).map_err(error_to_code)?;
                Ok(Self::Hqc(Arc::new(dk)))
            }
            0x0102 => {
                let sk = DecapsulationSeed::<CtaiSovereignMaxFrodo>::from_seed(**seed, epoch);
                let dk = ExpandedDecapsulationKey::from_seed(&sk).map_err(error_to_code)?;
                let dk = if cache_matrix_a {
                    dk.with_cached_frodo_matrix_a()
                } else {
                    dk
                };
                Ok(Self::Frodo(Arc::new(dk)))
            }
            0x0103 => {
                let sk = DecapsulationSeed::<CtaiSovereignBalanced>::from_seed(**seed, epoch);
                let dk = ExpandedDecapsulationKey::from_seed(&sk).map_err(error_to_code)?;
                Ok(Self::Balanced(Arc::new(dk)))
            }
            0x0112 => {
                let sk = DecapsulationSeed::<CtaiSovereignTurboMrae>::from_seed(**seed, epoch);
                let dk = ExpandedDecapsulationKey::from_seed(&sk).map_err(error_to_code)?;
                let dk = if cache_matrix_a {
                    dk.with_cached_frodo_matrix_a()
                } else {
                    dk
                };
                Ok(Self::TurboMrae(Arc::new(dk)))
            }
            0x0113 => {
                let sk = DecapsulationSeed::<CtaiSovereignTurboSwMrae>::from_seed(**seed, epoch);
                let dk = ExpandedDecapsulationKey::from_seed(&sk).map_err(error_to_code)?;
                let dk = if cache_matrix_a {
                    dk.with_cached_frodo_matrix_a()
                } else {
                    dk
                };
                Ok(Self::TurboSwMrae(Arc::new(dk)))
            }
            0x0114 => {
                let sk = DecapsulationSeed::<CtaiSovereignStreamAegis>::from_seed(**seed, epoch);
                let dk = ExpandedDecapsulationKey::from_seed(&sk).map_err(error_to_code)?;
                let dk = if cache_matrix_a {
                    dk.with_cached_frodo_matrix_a()
                } else {
                    dk
                };
                Ok(Self::StreamAegis(Arc::new(dk)))
            }
            0x0201 => {
                let sk = DecapsulationSeed::<CtaiInteropXWing>::from_seed(**seed, epoch);
                let dk = ExpandedDecapsulationKey::from_seed(&sk).map_err(error_to_code)?;
                Ok(Self::XWing(Arc::new(dk)))
            }
            0x0301 => {
                let sk = DecapsulationSeed::<Cnsa2Strict>::from_seed(**seed, epoch);
                let dk = ExpandedDecapsulationKey::from_seed(&sk).map_err(error_to_code)?;
                Ok(Self::Cnsa2(Arc::new(dk)))
            }
            _ => Err(CTAI_ERR_INVALID_ARGUMENT),
        }
    }

    const fn suite_id(&self) -> u16 {
        match self {
            Self::Hqc(_) => 0x0101,
            Self::Frodo(_) => 0x0102,
            Self::Balanced(_) => 0x0103,
            Self::TurboMrae(_) => 0x0112,
            Self::TurboSwMrae(_) => 0x0113,
            Self::StreamAegis(_) => 0x0114,
            Self::XWing(_) => 0x0201,
            Self::Cnsa2(_) => 0x0301,
        }
    }
}

enum PreparedSigState {
    Hqc(PreparedSigningKey<CtaiSovereignMaxHqc>),
    Frodo(PreparedSigningKey<CtaiSovereignMaxFrodo>),
    Balanced(PreparedSigningKey<CtaiSovereignBalanced>),
    TurboMrae(PreparedSigningKey<CtaiSovereignTurboMrae>),
    TurboSwMrae(PreparedSigningKey<CtaiSovereignTurboSwMrae>),
    StreamAegis(PreparedSigningKey<CtaiSovereignStreamAegis>),
    XWing(PreparedSigningKey<CtaiInteropXWing>),
    Cnsa2(PreparedSigningKey<Cnsa2Strict>),
}

impl PreparedSigState {
    fn new(suite_id: u16, seed: &Zeroizing<[u8; SEED_BYTES]>, epoch: u32) -> Result<Self, i32> {
        match suite_id {
            0x0101 => {
                let sk = SigningSeed::<CtaiSovereignMaxHqc>::from_seed(**seed, epoch);
                let pk = PreparedSigningKey::from_seed(&sk).map_err(error_to_code)?;
                Ok(Self::Hqc(pk))
            }
            0x0102 => {
                let sk = SigningSeed::<CtaiSovereignMaxFrodo>::from_seed(**seed, epoch);
                let pk = PreparedSigningKey::from_seed(&sk).map_err(error_to_code)?;
                Ok(Self::Frodo(pk))
            }
            0x0103 => {
                let sk = SigningSeed::<CtaiSovereignBalanced>::from_seed(**seed, epoch);
                let pk = PreparedSigningKey::from_seed(&sk).map_err(error_to_code)?;
                Ok(Self::Balanced(pk))
            }
            0x0112 => {
                let sk = SigningSeed::<CtaiSovereignTurboMrae>::from_seed(**seed, epoch);
                let pk = PreparedSigningKey::from_seed(&sk).map_err(error_to_code)?;
                Ok(Self::TurboMrae(pk))
            }
            0x0113 => {
                let sk = SigningSeed::<CtaiSovereignTurboSwMrae>::from_seed(**seed, epoch);
                let pk = PreparedSigningKey::from_seed(&sk).map_err(error_to_code)?;
                Ok(Self::TurboSwMrae(pk))
            }
            0x0114 => {
                let sk = SigningSeed::<CtaiSovereignStreamAegis>::from_seed(**seed, epoch);
                let pk = PreparedSigningKey::from_seed(&sk).map_err(error_to_code)?;
                Ok(Self::StreamAegis(pk))
            }
            0x0201 => {
                let sk = SigningSeed::<CtaiInteropXWing>::from_seed(**seed, epoch);
                let pk = PreparedSigningKey::from_seed(&sk).map_err(error_to_code)?;
                Ok(Self::XWing(pk))
            }
            0x0301 => {
                let sk = SigningSeed::<Cnsa2Strict>::from_seed(**seed, epoch);
                let pk = PreparedSigningKey::from_seed(&sk).map_err(error_to_code)?;
                Ok(Self::Cnsa2(pk))
            }
            _ => Err(CTAI_ERR_INVALID_ARGUMENT),
        }
    }

    const fn suite_id(&self) -> u16 {
        match self {
            Self::Hqc(_) => 0x0101,
            Self::Frodo(_) => 0x0102,
            Self::Balanced(_) => 0x0103,
            Self::TurboMrae(_) => 0x0112,
            Self::TurboSwMrae(_) => 0x0113,
            Self::StreamAegis(_) => 0x0114,
            Self::XWing(_) => 0x0201,
            Self::Cnsa2(_) => 0x0301,
        }
    }
}

fn open_expanded_typed<S: EnvelopeSuite>(
    dk: &ExpandedDecapsulationKey<S>,
    policy: &MinimumPolicy,
    exp_vk_bytes: Option<&[u8]>,
    env: &[u8],
    aad: &[u8],
) -> Result<Zeroizing<Vec<u8>>, i32> {
    let exp_vk = match exp_vk_bytes {
        Some(bytes) => Some(parse_verifying_key::<S>(bytes).map_err(error_to_code)?),
        None => None,
    };
    open_envelope_expanded(dk, exp_vk.as_ref(), env, aad, policy).map_err(error_to_code)
}

fn open_expanded_state(
    key: &ExpandedKemState,
    policy: &MinimumPolicy,
    exp_vk_bytes: Option<&[u8]>,
    env: &[u8],
    aad: &[u8],
) -> Result<Zeroizing<Vec<u8>>, i32> {
    match key {
        ExpandedKemState::Hqc(dk) => open_expanded_typed(dk, policy, exp_vk_bytes, env, aad),
        ExpandedKemState::Frodo(dk) => open_expanded_typed(dk, policy, exp_vk_bytes, env, aad),
        ExpandedKemState::Balanced(dk) => open_expanded_typed(dk, policy, exp_vk_bytes, env, aad),
        ExpandedKemState::TurboMrae(dk) => open_expanded_typed(dk, policy, exp_vk_bytes, env, aad),
        ExpandedKemState::TurboSwMrae(dk) => {
            open_expanded_typed(dk, policy, exp_vk_bytes, env, aad)
        }
        ExpandedKemState::StreamAegis(dk) => {
            open_expanded_typed(dk, policy, exp_vk_bytes, env, aad)
        }
        ExpandedKemState::XWing(dk) => open_expanded_typed(dk, policy, exp_vk_bytes, env, aad),
        ExpandedKemState::Cnsa2(dk) => open_expanded_typed(dk, policy, exp_vk_bytes, env, aad),
    }
}

fn multi_open_expanded_typed<S: EnvelopeSuite>(
    dk: &ExpandedDecapsulationKey<S>,
    policy: &MinimumPolicy,
    exp_vk_bytes: Option<&[u8]>,
    env: &[u8],
    aad: &[u8],
) -> Result<Zeroizing<Vec<u8>>, i32> {
    let exp_vk = match exp_vk_bytes {
        Some(bytes) => Some(parse_verifying_key::<S>(bytes).map_err(error_to_code)?),
        None => None,
    };
    open_multi_recipient_expanded(dk, exp_vk.as_ref(), env, aad, policy).map_err(error_to_code)
}

fn multi_open_expanded_state(
    key: &ExpandedKemState,
    policy: &MinimumPolicy,
    exp_vk_bytes: Option<&[u8]>,
    env: &[u8],
    aad: &[u8],
) -> Result<Zeroizing<Vec<u8>>, i32> {
    match key {
        ExpandedKemState::Hqc(dk) => multi_open_expanded_typed(dk, policy, exp_vk_bytes, env, aad),
        ExpandedKemState::Frodo(dk) => {
            multi_open_expanded_typed(dk, policy, exp_vk_bytes, env, aad)
        }
        ExpandedKemState::Balanced(dk) => {
            multi_open_expanded_typed(dk, policy, exp_vk_bytes, env, aad)
        }
        ExpandedKemState::TurboMrae(dk) => {
            multi_open_expanded_typed(dk, policy, exp_vk_bytes, env, aad)
        }
        ExpandedKemState::TurboSwMrae(dk) => {
            multi_open_expanded_typed(dk, policy, exp_vk_bytes, env, aad)
        }
        ExpandedKemState::StreamAegis(dk) => {
            multi_open_expanded_typed(dk, policy, exp_vk_bytes, env, aad)
        }
        ExpandedKemState::XWing(dk) => {
            multi_open_expanded_typed(dk, policy, exp_vk_bytes, env, aad)
        }
        ExpandedKemState::Cnsa2(dk) => {
            multi_open_expanded_typed(dk, policy, exp_vk_bytes, env, aad)
        }
    }
}

fn seal_prepared_typed<S: EnvelopeSuite>(
    sk: &PreparedSigningKey<S>,
    policy: &MinimumPolicy,
    recip_ek_bytes: &[u8],
    pt: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, i32> {
    let recip_ek = parse_encapsulation_key::<S>(recip_ek_bytes).map_err(error_to_code)?;
    with_v1_drbg(|rng| {
        seal_envelope_prepared(rng, &recip_ek, Some(sk), pt, aad, policy).map_err(error_to_code)
    })
}

fn seal_prepared_state(
    key: &PreparedSigState,
    policy: &MinimumPolicy,
    recip_ek_bytes: &[u8],
    pt: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, i32> {
    match key {
        PreparedSigState::Hqc(sk) => seal_prepared_typed(sk, policy, recip_ek_bytes, pt, aad),
        PreparedSigState::Frodo(sk) => seal_prepared_typed(sk, policy, recip_ek_bytes, pt, aad),
        PreparedSigState::Balanced(sk) => seal_prepared_typed(sk, policy, recip_ek_bytes, pt, aad),
        PreparedSigState::TurboMrae(sk) => seal_prepared_typed(sk, policy, recip_ek_bytes, pt, aad),
        PreparedSigState::TurboSwMrae(sk) => {
            seal_prepared_typed(sk, policy, recip_ek_bytes, pt, aad)
        }
        PreparedSigState::StreamAegis(sk) => {
            seal_prepared_typed(sk, policy, recip_ek_bytes, pt, aad)
        }
        PreparedSigState::XWing(sk) => seal_prepared_typed(sk, policy, recip_ek_bytes, pt, aad),
        PreparedSigState::Cnsa2(sk) => seal_prepared_typed(sk, policy, recip_ek_bytes, pt, aad),
    }
}

fn multi_seal_prepared_typed<S: EnvelopeSuite>(
    sk: &PreparedSigningKey<S>,
    policy: &MinimumPolicy,
    recip_eks_packed: &[u8],
    mode: RecipientMode,
    pt: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, i32> {
    let eks = unpack_recipient_eks::<S>(recip_eks_packed)?;
    let ek_refs: Vec<&EncapsulationKey<S>> = eks.iter().collect();
    with_v1_drbg(|rng| {
        seal_multi_recipient_prepared(rng, &ek_refs, mode, Some(sk), pt, aad, policy)
            .map_err(error_to_code)
    })
}

fn multi_seal_prepared_state(
    key: &PreparedSigState,
    policy: &MinimumPolicy,
    recip_eks_packed: &[u8],
    mode: RecipientMode,
    pt: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, i32> {
    match key {
        PreparedSigState::Hqc(sk) => {
            multi_seal_prepared_typed(sk, policy, recip_eks_packed, mode, pt, aad)
        }
        PreparedSigState::Frodo(sk) => {
            multi_seal_prepared_typed(sk, policy, recip_eks_packed, mode, pt, aad)
        }
        PreparedSigState::Balanced(sk) => {
            multi_seal_prepared_typed(sk, policy, recip_eks_packed, mode, pt, aad)
        }
        PreparedSigState::TurboMrae(sk) => {
            multi_seal_prepared_typed(sk, policy, recip_eks_packed, mode, pt, aad)
        }
        PreparedSigState::TurboSwMrae(sk) => {
            multi_seal_prepared_typed(sk, policy, recip_eks_packed, mode, pt, aad)
        }
        PreparedSigState::StreamAegis(sk) => {
            multi_seal_prepared_typed(sk, policy, recip_eks_packed, mode, pt, aad)
        }
        PreparedSigState::XWing(sk) => {
            multi_seal_prepared_typed(sk, policy, recip_eks_packed, mode, pt, aad)
        }
        PreparedSigState::Cnsa2(sk) => {
            multi_seal_prepared_typed(sk, policy, recip_eks_packed, mode, pt, aad)
        }
    }
}

fn sign_prepared_typed<S: EnvelopeSuite>(
    sk: &PreparedSigningKey<S>,
    policy: &MinimumPolicy,
    msg: &[u8],
    aad: &[u8],
    detached: bool,
) -> Result<Vec<u8>, i32> {
    with_v1_drbg(|rng| {
        sign_envelope_prepared(rng, sk, msg, aad, detached, policy).map_err(error_to_code)
    })
}

fn sign_prepared_state(
    key: &PreparedSigState,
    policy: &MinimumPolicy,
    msg: &[u8],
    aad: &[u8],
    detached: bool,
) -> Result<Vec<u8>, i32> {
    match key {
        PreparedSigState::Hqc(sk) => sign_prepared_typed(sk, policy, msg, aad, detached),
        PreparedSigState::Frodo(sk) => sign_prepared_typed(sk, policy, msg, aad, detached),
        PreparedSigState::Balanced(sk) => sign_prepared_typed(sk, policy, msg, aad, detached),
        PreparedSigState::TurboMrae(sk) => sign_prepared_typed(sk, policy, msg, aad, detached),
        PreparedSigState::TurboSwMrae(sk) => sign_prepared_typed(sk, policy, msg, aad, detached),
        PreparedSigState::StreamAegis(sk) => sign_prepared_typed(sk, policy, msg, aad, detached),
        PreparedSigState::XWing(sk) => sign_prepared_typed(sk, policy, msg, aad, detached),
        PreparedSigState::Cnsa2(sk) => sign_prepared_typed(sk, policy, msg, aad, detached),
    }
}

// ---------------------------------------------------------------------------
// Stateful Streaming & Cached Key Handle Tables (`0x04 StreamChunk` + Keys)
// ---------------------------------------------------------------------------

trait SealerOps: Send {
    fn seal_chunk(&mut self, plaintext: &[u8], is_final: bool) -> Result<Vec<u8>, CtaiError>;
    fn seal_chunk_into(
        &mut self,
        plaintext: &[u8],
        is_final: bool,
        out: &mut [u8],
    ) -> Result<usize, (i32, usize)>;
}

trait OpenerOps: Send {
    fn open_chunk(&mut self, chunk_wire: &[u8]) -> Result<Zeroizing<Vec<u8>>, CtaiError>;
    fn open_chunk_into(&mut self, chunk_wire: &[u8], out: &mut [u8])
    -> Result<usize, (i32, usize)>;
    fn finish(&mut self) -> Result<(), CtaiError>;
}

struct OwnedStreamSealer<S: EnvelopeSuite> {
    sealer: StreamSealer<S>,
    rng: CtaiDrbg<WasmEntropy>,
}

impl<S: EnvelopeSuite + Send> SealerOps for OwnedStreamSealer<S> {
    fn seal_chunk(&mut self, plaintext: &[u8], is_final: bool) -> Result<Vec<u8>, CtaiError> {
        self.sealer.seal_chunk(&mut self.rng, plaintext, is_final)
    }

    fn seal_chunk_into(
        &mut self,
        plaintext: &[u8],
        is_final: bool,
        out: &mut [u8],
    ) -> Result<usize, (i32, usize)> {
        let needed = self
            .sealer
            .next_chunk_wire_len(plaintext.len())
            .map_err(|e| (error_to_code(e), 0))?;
        if out.len() < needed {
            return Err((CTAI_ERR_BUFFER_TOO_SMALL, needed));
        }
        self.sealer
            .seal_chunk_into(&mut self.rng, plaintext, is_final, out)
            .map_err(|e| (error_to_code(e), 0))
    }
}

enum OpenerBacking<S: EnvelopeSuite> {
    Seed(*mut DecapsulationSeed<S>),
    Expanded(*const ExpandedDecapsulationKey<S>),
    Empty,
}

/// Owns either a boxed `DecapsulationSeed<S>` or a strong `Arc<ExpandedDecapsulationKey<S>>`
/// alongside the `StreamOpener<'static, S>` borrowing it.
///
/// Drop order invariant: `opener` MUST always be dropped BEFORE reclaiming the backing allocation.
struct OwnedStreamOpener<S: EnvelopeSuite> {
    opener: Option<StreamOpener<'static, S>>,
    backing: OpenerBacking<S>,
    _marker: PhantomData<DecapsulationSeed<S>>,
}

#[allow(unsafe_code)]
// SAFETY: `DecapsulationSeed<S>` is `Send`, `ExpandedDecapsulationKey<S>` is `Send + Sync`
// (pinned via strong `Arc`), and `StreamOpener<'_, S>` is `Send`. The backing pointer stays
// valid and immutable until `opener` is dropped in `finish` or `Drop`.
unsafe impl<S: EnvelopeSuite + Send + Sync> Send for OwnedStreamOpener<S> {}

impl<S: EnvelopeSuite> OwnedStreamOpener<S> {
    #[allow(unsafe_code)]
    fn new(
        seed: DecapsulationSeed<S>,
        aad: Vec<u8>,
        policy: MinimumPolicy,
    ) -> Result<Self, CtaiError> {
        if policy.require_sender_signature {
            return Err(CtaiError::PolicyViolation);
        }
        let seed_ptr = Box::into_raw(Box::new(seed));
        // SAFETY: `seed_ptr` stays valid and immutable until `opener` is dropped in `Drop` or `finish`.
        let seed_ref: &'static DecapsulationSeed<S> = unsafe { &*(seed_ptr as *const _) };
        match StreamOpener::new(seed_ref, aad, policy) {
            Ok(opener) => Ok(Self {
                opener: Some(opener),
                backing: OpenerBacking::Seed(seed_ptr),
                _marker: PhantomData,
            }),
            Err(err) => {
                // SAFETY: `StreamOpener::new` failed, so no reference remains; reclaim and drop `seed_ptr`.
                unsafe { drop(Box::from_raw(seed_ptr)) };
                Err(err)
            }
        }
    }

    #[allow(unsafe_code)]
    fn new_expanded(
        dk: Arc<ExpandedDecapsulationKey<S>>,
        aad: Vec<u8>,
        policy: MinimumPolicy,
    ) -> Result<Self, CtaiError> {
        if policy.require_sender_signature {
            return Err(CtaiError::PolicyViolation);
        }
        let dk_ptr = Arc::into_raw(dk);
        // SAFETY: `dk_ptr` holds a strong `Arc` keeping the immutable heap allocation pinned
        // until `drop_backing` runs strictly after `opener` is dropped.
        let dk_ref: &'static ExpandedDecapsulationKey<S> = unsafe { &*dk_ptr };
        match StreamOpener::new_expanded(dk_ref, aad, policy) {
            Ok(opener) => Ok(Self {
                opener: Some(opener),
                backing: OpenerBacking::Expanded(dk_ptr),
                _marker: PhantomData,
            }),
            Err(err) => {
                // SAFETY: `StreamOpener::new_expanded` failed so no reference remains; release `Arc`.
                unsafe { drop(Arc::from_raw(dk_ptr)) };
                Err(err)
            }
        }
    }

    #[allow(unsafe_code)]
    fn drop_backing(&mut self) {
        let backing = core::mem::replace(&mut self.backing, OpenerBacking::Empty);
        match backing {
            OpenerBacking::Seed(ptr) if !ptr.is_null() => {
                // SAFETY: `self.opener` has already been dropped or taken, so zero references into
                // `ptr` remain. `ptr` originated from `Box::into_raw` and is freed at most once.
                unsafe { drop(Box::from_raw(ptr)) };
            }
            OpenerBacking::Expanded(ptr) if !ptr.is_null() => {
                // SAFETY: `self.opener` has already been dropped or taken, so zero references into
                // `ptr` remain. `ptr` originated from `Arc::into_raw` and is released at most once.
                unsafe { drop(Arc::from_raw(ptr)) };
            }
            _ => {}
        }
    }
}

impl<S: EnvelopeSuite + Send + Sync> OpenerOps for OwnedStreamOpener<S> {
    fn open_chunk(&mut self, chunk_wire: &[u8]) -> Result<Zeroizing<Vec<u8>>, CtaiError> {
        let opener = self
            .opener
            .as_mut()
            .ok_or(CtaiError::StreamStateViolation)?;
        opener.open_chunk(chunk_wire)
    }

    fn open_chunk_into(
        &mut self,
        chunk_wire: &[u8],
        out: &mut [u8],
    ) -> Result<usize, (i32, usize)> {
        let opener = self
            .opener
            .as_mut()
            .ok_or((CTAI_ERR_STREAM_STATE_VIOLATION, 0))?;
        let needed = opener
            .peek_chunk_plaintext_len(chunk_wire)
            .map_err(|e| (error_to_code(e), 0))?;
        if out.len() < needed {
            return Err((CTAI_ERR_BUFFER_TOO_SMALL, needed));
        }
        opener
            .open_chunk_into(chunk_wire, out)
            .map_err(|e| (error_to_code(e), 0))
    }

    fn finish(&mut self) -> Result<(), CtaiError> {
        let opener = self.opener.take().ok_or(CtaiError::StreamStateViolation)?;
        let res = opener.finish();
        self.drop_backing();
        res
    }
}

impl<S: EnvelopeSuite> Drop for OwnedStreamOpener<S> {
    fn drop(&mut self) {
        // Drop `StreamOpener` first so the shared borrow of backing storage ends before reclamation.
        self.opener = None;
        self.drop_backing();
    }
}

#[cfg(any(target_arch = "wasm32", test))]
struct SlabSlot<T> {
    generation: u32,
    value: Option<T>,
}

/// O(1) generational slab table for single-threaded `wasm32` avoiding `Mutex`, `BTreeMap`,
/// and outer `Arc` overhead while preventing stale handle ABA aliasing via FIFO slot reuse
/// and permanent retirement once a slot exhausts its 18-bit generation counter.
#[cfg(any(target_arch = "wasm32", test))]
struct SlabTable<T> {
    slots: Vec<SlabSlot<T>>,
    free_list: VecDeque<u32>,
}

#[cfg(any(target_arch = "wasm32", test))]
impl<T> SlabTable<T> {
    const INDEX_BITS: u32 = 14;
    const INDEX_MASK: u32 = (1u32 << Self::INDEX_BITS) - 1;
    const MAX_SLOTS: usize = (Self::INDEX_MASK as usize) + 1;
    const MAX_GEN: u32 = 0x3_FFFF;

    const fn new() -> Self {
        Self {
            slots: Vec::new(),
            free_list: VecDeque::new(),
        }
    }

    const fn encode(idx: u32, generation: u32) -> u32 {
        ((generation & Self::MAX_GEN) << Self::INDEX_BITS) | (idx & Self::INDEX_MASK)
    }

    const fn decode(handle: u32) -> Option<(usize, u32)> {
        let generation = handle >> Self::INDEX_BITS;
        if generation == 0 {
            return None;
        }
        let idx = (handle & Self::INDEX_MASK) as usize;
        Some((idx, generation))
    }

    fn insert(&mut self, value: T, full_err: i32) -> Result<u32, i32> {
        while let Some(idx) = self.free_list.pop_front() {
            if let Some(slot) = self.slots.get_mut(idx as usize)
                && slot.generation != 0
                && slot.value.is_none()
            {
                slot.value = Some(value);
                return Ok(Self::encode(idx, slot.generation));
            }
        }
        if self.slots.len() >= Self::MAX_SLOTS {
            return Err(full_err);
        }
        let idx = u32::try_from(self.slots.len()).map_err(|_| full_err)?;
        self.slots.push(SlabSlot {
            generation: 1,
            value: Some(value),
        });
        Ok(Self::encode(idx, 1))
    }

    fn get(&self, handle: u32) -> Option<&T> {
        let (idx, generation) = Self::decode(handle)?;
        let slot = self.slots.get(idx)?;
        if slot.generation != generation {
            return None;
        }
        slot.value.as_ref()
    }

    #[cfg(target_arch = "wasm32")]
    fn get_mut(&mut self, handle: u32) -> Option<&mut T> {
        let (idx, generation) = Self::decode(handle)?;
        let slot = self.slots.get_mut(idx)?;
        if slot.generation != generation {
            return None;
        }
        slot.value.as_mut()
    }

    fn remove(&mut self, handle: u32) -> Option<T> {
        let (idx, generation) = Self::decode(handle)?;
        let slot = self.slots.get_mut(idx)?;
        if slot.generation != generation {
            return None;
        }
        let removed = slot.value.take()?;
        if slot.generation >= Self::MAX_GEN {
            // Permanently retire the slot so stale handles can never alias a future generation.
            slot.generation = 0;
        } else {
            slot.generation += 1;
            if let Ok(idx_u32) = u32::try_from(idx) {
                self.free_list.push_back(idx_u32);
            }
        }
        Some(removed)
    }
}

#[cfg(any(target_arch = "wasm32", test))]
fn drain_deferred_frees<T>(table: &mut SlabTable<T>, deferred: &RefCell<Vec<u32>>) -> Vec<T> {
    let pending = match deferred.try_borrow_mut() {
        Ok(mut queue) if !queue.is_empty() => core::mem::take(&mut *queue),
        _ => return Vec::new(),
    };
    let mut removed = Vec::with_capacity(pending.len());
    for handle in pending {
        if let Some(item) = table.remove(handle) {
            removed.push(item);
        }
    }
    removed
}

#[cfg(any(target_arch = "wasm32", test))]
fn flush_deferred_frees<T>(table_cell: &RefCell<SlabTable<T>>, deferred: &RefCell<Vec<u32>>) {
    let has_pending = deferred.try_borrow().is_ok_and(|queue| !queue.is_empty());
    if !has_pending {
        return;
    }
    let removed = if let Ok(mut table) = table_cell.try_borrow_mut() {
        drain_deferred_frees(&mut table, deferred)
    } else {
        Vec::new()
    };
    drop(removed);
}

#[cfg(any(target_arch = "wasm32", test))]
fn free_or_defer<T>(table_cell: &RefCell<SlabTable<T>>, deferred: &RefCell<Vec<u32>>, handle: u32) {
    if handle == 0 {
        return;
    }
    let removed = if let Ok(mut table) = table_cell.try_borrow_mut() {
        let mut removed = drain_deferred_frees(&mut table, deferred);
        if let Some(item) = table.remove(handle) {
            removed.push(item);
        }
        removed
    } else {
        if let Ok(mut queue) = deferred.try_borrow_mut()
            && !queue.contains(&handle)
        {
            queue.push(handle);
        }
        Vec::new()
    };
    drop(removed);
}

#[cfg(target_arch = "wasm32")]
thread_local! {
    static WASM_SEALERS: RefCell<SlabTable<Box<dyn SealerOps>>> = const { RefCell::new(SlabTable::new()) };
    static WASM_SEALERS_DEFERRED_FREE: RefCell<Vec<u32>> = const { RefCell::new(Vec::new()) };
    static WASM_OPENERS: RefCell<SlabTable<Box<dyn OpenerOps>>> = const { RefCell::new(SlabTable::new()) };
    static WASM_OPENERS_DEFERRED_FREE: RefCell<Vec<u32>> = const { RefCell::new(Vec::new()) };
    static WASM_KEM_KEYS: RefCell<SlabTable<ExpandedKemState>> = const { RefCell::new(SlabTable::new()) };
    static WASM_SIG_KEYS: RefCell<SlabTable<Arc<PreparedSigState>>> = const { RefCell::new(SlabTable::new()) };
}

#[cfg(target_arch = "wasm32")]
fn insert_sealer(sealer: Box<dyn SealerOps>) -> Result<u32, i32> {
    let (res, deferred_removed) = WASM_SEALERS.with(|cell| {
        let mut table = match cell.try_borrow_mut() {
            Ok(t) => t,
            Err(_) => return (Err(CTAI_ERR_STREAM_STATE_VIOLATION), Vec::new()),
        };
        let deferred_removed =
            WASM_SEALERS_DEFERRED_FREE.with(|q| drain_deferred_frees(&mut table, q));
        let inserted = table.insert(sealer, CTAI_ERR_STREAM_STATE_VIOLATION);
        (inserted, deferred_removed)
    });
    drop(deferred_removed);
    res
}

#[cfg(target_arch = "wasm32")]
fn with_sealer_mut<R>(handle: u32, f: impl FnOnce(&mut dyn SealerOps) -> R) -> Result<R, i32> {
    WASM_SEALERS.with(|cell| {
        WASM_SEALERS_DEFERRED_FREE.with(|q| flush_deferred_frees(cell, q));
    });
    let res = WASM_SEALERS.with(|cell| {
        let mut table = cell
            .try_borrow_mut()
            .map_err(|_| CTAI_ERR_STREAM_STATE_VIOLATION)?;
        let sealer = table
            .get_mut(handle)
            .ok_or(CTAI_ERR_STREAM_STATE_VIOLATION)?;
        Ok(f(&mut **sealer))
    });
    WASM_SEALERS.with(|cell| {
        WASM_SEALERS_DEFERRED_FREE.with(|q| flush_deferred_frees(cell, q));
    });
    res
}

#[cfg(target_arch = "wasm32")]
fn free_sealer(handle: u32) {
    WASM_SEALERS.with(|cell| {
        WASM_SEALERS_DEFERRED_FREE.with(|q| free_or_defer(cell, q, handle));
    });
}

#[cfg(target_arch = "wasm32")]
fn insert_opener(opener: Box<dyn OpenerOps>) -> Result<u32, i32> {
    let (res, deferred_removed) = WASM_OPENERS.with(|cell| {
        let mut table = match cell.try_borrow_mut() {
            Ok(t) => t,
            Err(_) => return (Err(CTAI_ERR_STREAM_STATE_VIOLATION), Vec::new()),
        };
        let deferred_removed =
            WASM_OPENERS_DEFERRED_FREE.with(|q| drain_deferred_frees(&mut table, q));
        let inserted = table.insert(opener, CTAI_ERR_STREAM_STATE_VIOLATION);
        (inserted, deferred_removed)
    });
    drop(deferred_removed);
    res
}

#[cfg(target_arch = "wasm32")]
fn with_opener_mut<R>(handle: u32, f: impl FnOnce(&mut dyn OpenerOps) -> R) -> Result<R, i32> {
    WASM_OPENERS.with(|cell| {
        WASM_OPENERS_DEFERRED_FREE.with(|q| flush_deferred_frees(cell, q));
    });
    let res = WASM_OPENERS.with(|cell| {
        let mut table = cell
            .try_borrow_mut()
            .map_err(|_| CTAI_ERR_STREAM_STATE_VIOLATION)?;
        let opener = table
            .get_mut(handle)
            .ok_or(CTAI_ERR_STREAM_STATE_VIOLATION)?;
        Ok(f(&mut **opener))
    });
    WASM_OPENERS.with(|cell| {
        WASM_OPENERS_DEFERRED_FREE.with(|q| flush_deferred_frees(cell, q));
    });
    res
}

#[cfg(target_arch = "wasm32")]
fn free_opener(handle: u32) {
    WASM_OPENERS.with(|cell| {
        WASM_OPENERS_DEFERRED_FREE.with(|q| free_or_defer(cell, q, handle));
    });
}

#[cfg(target_arch = "wasm32")]
fn insert_kem_key(key: ExpandedKemState) -> Result<u32, i32> {
    WASM_KEM_KEYS.with(|cell| {
        let mut table = cell
            .try_borrow_mut()
            .map_err(|_| CTAI_ERR_INVALID_ARGUMENT)?;
        table.insert(key, CTAI_ERR_INVALID_ARGUMENT)
    })
}

#[cfg(target_arch = "wasm32")]
fn get_kem_key(handle: u32) -> Result<ExpandedKemState, i32> {
    WASM_KEM_KEYS.with(|cell| {
        let table = cell.try_borrow().map_err(|_| CTAI_ERR_INVALID_ARGUMENT)?;
        table.get(handle).cloned().ok_or(CTAI_ERR_INVALID_ARGUMENT)
    })
}

#[cfg(target_arch = "wasm32")]
fn free_kem_key(handle: u32) {
    if handle == 0 {
        return;
    }
    let removed = WASM_KEM_KEYS.with(|cell| {
        cell.try_borrow_mut()
            .ok()
            .and_then(|mut table| table.remove(handle))
    });
    drop(removed);
}

#[cfg(target_arch = "wasm32")]
fn insert_sig_key(key: PreparedSigState) -> Result<u32, i32> {
    WASM_SIG_KEYS.with(|cell| {
        let mut table = cell
            .try_borrow_mut()
            .map_err(|_| CTAI_ERR_INVALID_ARGUMENT)?;
        table.insert(Arc::new(key), CTAI_ERR_INVALID_ARGUMENT)
    })
}

#[cfg(target_arch = "wasm32")]
fn with_sig_key<R>(handle: u32, f: impl FnOnce(&PreparedSigState) -> R) -> Result<R, i32> {
    // Clone the strong `Arc` and drop the `RefCell` borrow before invoking signing or host RNG
    // callbacks so reentrant `ctai_wasm_sig_key_free` / `prepare` calls never fail to borrow.
    let key = WASM_SIG_KEYS.with(|cell| {
        let table = cell.try_borrow().map_err(|_| CTAI_ERR_INVALID_ARGUMENT)?;
        table.get(handle).cloned().ok_or(CTAI_ERR_INVALID_ARGUMENT)
    })?;
    Ok(f(&key))
}

#[cfg(target_arch = "wasm32")]
fn free_sig_key(handle: u32) {
    if handle == 0 {
        return;
    }
    let removed = WASM_SIG_KEYS.with(|cell| {
        cell.try_borrow_mut()
            .ok()
            .and_then(|mut table| table.remove(handle))
    });
    drop(removed);
}

#[cfg(not(target_arch = "wasm32"))]
struct HandleTable<T> {
    next_id: u32,
    entries: BTreeMap<u32, T>,
}

#[cfg(not(target_arch = "wasm32"))]
impl<T> HandleTable<T> {
    const fn new() -> Self {
        Self {
            next_id: 1,
            entries: BTreeMap::new(),
        }
    }

    fn insert(&mut self, value: T) -> Result<u32, i32> {
        if self.entries.len() == u32::MAX as usize {
            return Err(CTAI_ERR_STREAM_STATE_VIOLATION);
        }
        loop {
            let id = self.next_id;
            self.next_id = self.next_id.wrapping_add(1);
            if self.next_id == 0 {
                self.next_id = 1;
            }
            if id != 0 && !self.entries.contains_key(&id) {
                self.entries.insert(id, value);
                return Ok(id);
            }
        }
    }
}

#[cfg(not(target_arch = "wasm32"))]
type SealerEntry = Arc<Mutex<Box<dyn SealerOps>>>;
#[cfg(not(target_arch = "wasm32"))]
type OpenerEntry = Arc<Mutex<Box<dyn OpenerOps>>>;

#[cfg(not(target_arch = "wasm32"))]
static SEALERS: Mutex<HandleTable<SealerEntry>> = Mutex::new(HandleTable::new());
#[cfg(not(target_arch = "wasm32"))]
static OPENERS: Mutex<HandleTable<OpenerEntry>> = Mutex::new(HandleTable::new());
#[cfg(not(target_arch = "wasm32"))]
static KEM_KEYS: Mutex<HandleTable<ExpandedKemState>> = Mutex::new(HandleTable::new());
#[cfg(not(target_arch = "wasm32"))]
static SIG_KEYS: Mutex<HandleTable<Arc<PreparedSigState>>> = Mutex::new(HandleTable::new());

#[cfg(not(target_arch = "wasm32"))]
fn lock_table<T>(mutex: &Mutex<HandleTable<T>>) -> MutexGuard<'_, HandleTable<T>> {
    match mutex.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    }
}

#[cfg(not(target_arch = "wasm32"))]
fn get_handle<T>(
    mutex: &Mutex<HandleTable<Arc<Mutex<T>>>>,
    handle: u32,
) -> Result<Arc<Mutex<T>>, i32> {
    if handle == 0 {
        return Err(CTAI_ERR_STREAM_STATE_VIOLATION);
    }
    let table = lock_table(mutex);
    table
        .entries
        .get(&handle)
        .cloned()
        .ok_or(CTAI_ERR_STREAM_STATE_VIOLATION)
}

#[cfg(not(target_arch = "wasm32"))]
fn remove_handle_if_same<T>(
    mutex: &Mutex<HandleTable<Arc<Mutex<T>>>>,
    handle: u32,
    target: &Arc<Mutex<T>>,
) {
    let mut table = lock_table(mutex);
    if table
        .entries
        .get(&handle)
        .is_some_and(|current| Arc::ptr_eq(current, target))
    {
        let _ = table.entries.remove(&handle);
    }
}

#[cfg(not(target_arch = "wasm32"))]
fn insert_sealer(sealer: Box<dyn SealerOps>) -> Result<u32, i32> {
    let entry = Arc::new(Mutex::new(sealer));
    let mut table = lock_table(&SEALERS);
    table.insert(entry)
}

#[cfg(not(target_arch = "wasm32"))]
fn with_sealer_mut<R>(handle: u32, f: impl FnOnce(&mut dyn SealerOps) -> R) -> Result<R, i32> {
    let entry = get_handle(&SEALERS, handle)?;
    let mut sealer = match entry.lock() {
        Ok(guard) => guard,
        Err(poisoned) => {
            drop(poisoned);
            remove_handle_if_same(&SEALERS, handle, &entry);
            return Err(CTAI_ERR_STREAM_STATE_VIOLATION);
        }
    };
    Ok(f(&mut **sealer))
}

#[cfg(not(target_arch = "wasm32"))]
fn free_sealer(handle: u32) {
    if handle == 0 {
        return;
    }
    let removed = {
        let mut table = lock_table(&SEALERS);
        table.entries.remove(&handle)
    };
    drop(removed);
}

#[cfg(not(target_arch = "wasm32"))]
fn insert_opener(opener: Box<dyn OpenerOps>) -> Result<u32, i32> {
    let entry = Arc::new(Mutex::new(opener));
    let mut table = lock_table(&OPENERS);
    table.insert(entry)
}

#[cfg(not(target_arch = "wasm32"))]
fn with_opener_mut<R>(handle: u32, f: impl FnOnce(&mut dyn OpenerOps) -> R) -> Result<R, i32> {
    let entry = get_handle(&OPENERS, handle)?;
    let mut opener = match entry.lock() {
        Ok(guard) => guard,
        Err(poisoned) => {
            drop(poisoned);
            remove_handle_if_same(&OPENERS, handle, &entry);
            return Err(CTAI_ERR_STREAM_STATE_VIOLATION);
        }
    };
    Ok(f(&mut **opener))
}

#[cfg(not(target_arch = "wasm32"))]
fn free_opener(handle: u32) {
    if handle == 0 {
        return;
    }
    let removed = {
        let mut table = lock_table(&OPENERS);
        table.entries.remove(&handle)
    };
    drop(removed);
}

#[cfg(not(target_arch = "wasm32"))]
fn insert_kem_key(key: ExpandedKemState) -> Result<u32, i32> {
    let mut table = lock_table(&KEM_KEYS);
    table.insert(key).map_err(|_| CTAI_ERR_INVALID_ARGUMENT)
}

#[cfg(not(target_arch = "wasm32"))]
fn get_kem_key(handle: u32) -> Result<ExpandedKemState, i32> {
    if handle == 0 {
        return Err(CTAI_ERR_INVALID_ARGUMENT);
    }
    let table = lock_table(&KEM_KEYS);
    table
        .entries
        .get(&handle)
        .cloned()
        .ok_or(CTAI_ERR_INVALID_ARGUMENT)
}

#[cfg(not(target_arch = "wasm32"))]
fn free_kem_key(handle: u32) {
    if handle == 0 {
        return;
    }
    let removed = {
        let mut table = lock_table(&KEM_KEYS);
        table.entries.remove(&handle)
    };
    drop(removed);
}

#[cfg(not(target_arch = "wasm32"))]
fn insert_sig_key(key: PreparedSigState) -> Result<u32, i32> {
    let mut table = lock_table(&SIG_KEYS);
    table
        .insert(Arc::new(key))
        .map_err(|_| CTAI_ERR_INVALID_ARGUMENT)
}

#[cfg(not(target_arch = "wasm32"))]
fn with_sig_key<R>(handle: u32, f: impl FnOnce(&PreparedSigState) -> R) -> Result<R, i32> {
    if handle == 0 {
        return Err(CTAI_ERR_INVALID_ARGUMENT);
    }
    let key = {
        let table = lock_table(&SIG_KEYS);
        table
            .entries
            .get(&handle)
            .cloned()
            .ok_or(CTAI_ERR_INVALID_ARGUMENT)?
    };
    Ok(f(&key))
}

#[cfg(not(target_arch = "wasm32"))]
fn free_sig_key(handle: u32) {
    if handle == 0 {
        return;
    }
    let removed = {
        let mut table = lock_table(&SIG_KEYS);
        table.entries.remove(&handle)
    };
    drop(removed);
}

fn stream_sealer_new_impl<S: EnvelopeSuite + Send>(
    policy: &MinimumPolicy,
    recip_ek_bytes: &[u8],
    aad: &[u8],
) -> Result<Box<dyn SealerOps>, i32> {
    if policy.require_sender_signature {
        return Err(CTAI_ERR_POLICY_VIOLATION);
    }
    let recip_ek = parse_encapsulation_key::<S>(recip_ek_bytes).map_err(error_to_code)?;
    let mut rng = CtaiDrbg::new_from_entropy(WasmEntropy).map_err(error_to_code)?;
    let sealer = StreamSealer::new(&mut rng, &recip_ek, aad, policy).map_err(error_to_code)?;
    Ok(Box::new(OwnedStreamSealer { sealer, rng }))
}

fn stream_opener_new_impl<S: EnvelopeSuite + Send + Sync>(
    policy: &MinimumPolicy,
    recip_seed: Zeroizing<[u8; SEED_BYTES]>,
    recip_epoch: u32,
    aad: &[u8],
) -> Result<Box<dyn OpenerOps>, i32> {
    if policy.require_sender_signature {
        return Err(CTAI_ERR_POLICY_VIOLATION);
    }
    let sk = DecapsulationSeed::<S>::from_seed(*recip_seed, recip_epoch);
    let opener = OwnedStreamOpener::new(sk, aad.to_vec(), *policy).map_err(error_to_code)?;
    Ok(Box::new(opener))
}

fn stream_opener_new_expanded_state(
    key: ExpandedKemState,
    policy: &MinimumPolicy,
    aad: &[u8],
) -> Result<Box<dyn OpenerOps>, i32> {
    if policy.require_sender_signature {
        return Err(CTAI_ERR_POLICY_VIOLATION);
    }
    let opener: Box<dyn OpenerOps> = match key {
        ExpandedKemState::Hqc(dk) => Box::new(
            OwnedStreamOpener::new_expanded(dk, aad.to_vec(), *policy).map_err(error_to_code)?,
        ),
        ExpandedKemState::Frodo(dk) => Box::new(
            OwnedStreamOpener::new_expanded(dk, aad.to_vec(), *policy).map_err(error_to_code)?,
        ),
        ExpandedKemState::Balanced(dk) => Box::new(
            OwnedStreamOpener::new_expanded(dk, aad.to_vec(), *policy).map_err(error_to_code)?,
        ),
        ExpandedKemState::TurboMrae(dk) => Box::new(
            OwnedStreamOpener::new_expanded(dk, aad.to_vec(), *policy).map_err(error_to_code)?,
        ),
        ExpandedKemState::TurboSwMrae(dk) => Box::new(
            OwnedStreamOpener::new_expanded(dk, aad.to_vec(), *policy).map_err(error_to_code)?,
        ),
        ExpandedKemState::StreamAegis(dk) => Box::new(
            OwnedStreamOpener::new_expanded(dk, aad.to_vec(), *policy).map_err(error_to_code)?,
        ),
        ExpandedKemState::XWing(dk) => Box::new(
            OwnedStreamOpener::new_expanded(dk, aad.to_vec(), *policy).map_err(error_to_code)?,
        ),
        ExpandedKemState::Cnsa2(dk) => Box::new(
            OwnedStreamOpener::new_expanded(dk, aad.to_vec(), *policy).map_err(error_to_code)?,
        ),
    };
    Ok(opener)
}

// ---------------------------------------------------------------------------
// 0x05 SessionChannel & 0x07 MerkleBatchSigned State Enums & Handle Tables
// ---------------------------------------------------------------------------

macro_rules! match_suite_enum {
    ($enum_ty:ident, $val:expr, $inner:ident => $body:expr) => {
        match $val {
            $enum_ty::Hqc($inner) => $body,
            $enum_ty::Frodo($inner) => $body,
            $enum_ty::Balanced($inner) => $body,
            $enum_ty::TurboMrae($inner) => $body,
            $enum_ty::TurboSwMrae($inner) => $body,
            $enum_ty::StreamAegis($inner) => $body,
            $enum_ty::XWing($inner) => $body,
            $enum_ty::Cnsa2($inner) => $body,
        }
    };
}

macro_rules! match_suite_pair {
    ($a_ty:ident, $a:expr, $b_ty:ident, $b:expr, ($va:ident, $vb:ident) => $body:expr, _ => $mismatch:expr) => {
        match ($a, $b) {
            ($a_ty::Hqc($va), $b_ty::Hqc($vb)) => $body,
            ($a_ty::Frodo($va), $b_ty::Frodo($vb)) => $body,
            ($a_ty::Balanced($va), $b_ty::Balanced($vb)) => $body,
            ($a_ty::TurboMrae($va), $b_ty::TurboMrae($vb)) => $body,
            ($a_ty::TurboSwMrae($va), $b_ty::TurboSwMrae($vb)) => $body,
            ($a_ty::StreamAegis($va), $b_ty::StreamAegis($vb)) => $body,
            ($a_ty::XWing($va), $b_ty::XWing($vb)) => $body,
            ($a_ty::Cnsa2($va), $b_ty::Cnsa2($vb)) => $body,
            _ => $mismatch,
        }
    };
}

enum SessionPendingState {
    Hqc(PendingSessionInitiator<CtaiSovereignMaxHqc>),
    Frodo(PendingSessionInitiator<CtaiSovereignMaxFrodo>),
    Balanced(PendingSessionInitiator<CtaiSovereignBalanced>),
    TurboMrae(PendingSessionInitiator<CtaiSovereignTurboMrae>),
    TurboSwMrae(PendingSessionInitiator<CtaiSovereignTurboSwMrae>),
    StreamAegis(PendingSessionInitiator<CtaiSovereignStreamAegis>),
    XWing(PendingSessionInitiator<CtaiInteropXWing>),
    Cnsa2(PendingSessionInitiator<Cnsa2Strict>),
}

impl ZeroizeOnDrop for SessionPendingState {}

struct SessionPendingEntry {
    state: SessionPendingState,
    key_epoch: u32,
    max_envelope_bytes: usize,
}

impl ZeroizeOnDrop for SessionPendingEntry {}

enum SessionChannelState {
    Hqc(SessionChannel<CtaiSovereignMaxHqc>),
    Frodo(SessionChannel<CtaiSovereignMaxFrodo>),
    Balanced(SessionChannel<CtaiSovereignBalanced>),
    TurboMrae(SessionChannel<CtaiSovereignTurboMrae>),
    TurboSwMrae(SessionChannel<CtaiSovereignTurboSwMrae>),
    StreamAegis(SessionChannel<CtaiSovereignStreamAegis>),
    XWing(SessionChannel<CtaiInteropXWing>),
    Cnsa2(SessionChannel<Cnsa2Strict>),
}

impl ZeroizeOnDrop for SessionChannelState {}

struct SessionChannelEntry {
    state: Option<SessionChannelState>,
    is_initiator: bool,
}

impl ZeroizeOnDrop for SessionChannelEntry {}

enum SessionPendingRekeyState {
    Hqc(PendingPqRekey<CtaiSovereignMaxHqc>),
    Frodo(PendingPqRekey<CtaiSovereignMaxFrodo>),
    Balanced(PendingPqRekey<CtaiSovereignBalanced>),
    TurboMrae(PendingPqRekey<CtaiSovereignTurboMrae>),
    TurboSwMrae(PendingPqRekey<CtaiSovereignTurboSwMrae>),
    StreamAegis(PendingPqRekey<CtaiSovereignStreamAegis>),
    XWing(PendingPqRekey<CtaiInteropXWing>),
    Cnsa2(PendingPqRekey<Cnsa2Strict>),
}

impl ZeroizeOnDrop for SessionPendingRekeyState {}

struct SessionPendingRekeyEntry {
    state: SessionPendingRekeyState,
    session_id: Zeroizing<[u8; SESSION_ID_BYTES]>,
}

impl ZeroizeOnDrop for SessionPendingRekeyEntry {}

enum MerkleBatchState {
    Hqc(MerkleBatchResult<CtaiSovereignMaxHqc>),
    Frodo(MerkleBatchResult<CtaiSovereignMaxFrodo>),
    Balanced(MerkleBatchResult<CtaiSovereignBalanced>),
    TurboMrae(MerkleBatchResult<CtaiSovereignTurboMrae>),
    TurboSwMrae(MerkleBatchResult<CtaiSovereignTurboSwMrae>),
    StreamAegis(MerkleBatchResult<CtaiSovereignStreamAegis>),
    XWing(MerkleBatchResult<CtaiInteropXWing>),
    Cnsa2(MerkleBatchResult<Cnsa2Strict>),
}

impl ZeroizeOnDrop for MerkleBatchState {}

enum MerkleVerifiedRootState {
    Hqc(VerifiedMerkleRoot<CtaiSovereignMaxHqc>),
    Frodo(VerifiedMerkleRoot<CtaiSovereignMaxFrodo>),
    Balanced(VerifiedMerkleRoot<CtaiSovereignBalanced>),
    TurboMrae(VerifiedMerkleRoot<CtaiSovereignTurboMrae>),
    TurboSwMrae(VerifiedMerkleRoot<CtaiSovereignTurboSwMrae>),
    StreamAegis(VerifiedMerkleRoot<CtaiSovereignStreamAegis>),
    XWing(VerifiedMerkleRoot<CtaiInteropXWing>),
    Cnsa2(VerifiedMerkleRoot<Cnsa2Strict>),
}

fn precheck_server_hello_typed<S: EnvelopeSuite>(
    pending: &PendingSessionInitiator<S>,
    key_epoch: u32,
    max_envelope_bytes: usize,
    server_hello: &[u8],
) -> Result<(), i32> {
    if server_hello.len() != SESSION_SERVER_FINISH_BYTES || server_hello.len() > max_envelope_bytes
    {
        return Err(CTAI_ERR_MALFORMED_HEADER);
    }
    let mut cursor = server_hello;
    let header = parse_header::<S>(&mut cursor).map_err(error_to_code)?;
    if header.envelope_type != EnvelopeType::SessionChannel
        || header.flags != FLAG_SESSION_HANDSHAKE_ACK
        || header.header_len != 16
    {
        return Err(CTAI_ERR_MALFORMED_HEADER);
    }
    if header.key_epoch != key_epoch {
        return Err(CTAI_ERR_KEY_EPOCH_EXPIRED);
    }
    let sid_slice = cursor
        .get(..SESSION_ID_BYTES)
        .ok_or(CTAI_ERR_MALFORMED_HEADER)?;
    if sid_slice != pending.session_id().as_slice() {
        return Err(CTAI_ERR_STREAM_STATE_VIOLATION);
    }
    Ok(())
}

impl SessionPendingEntry {
    fn precheck_server_hello(&self, server_hello: &[u8]) -> Result<(), i32> {
        match_suite_enum!(
            SessionPendingState,
            &self.state,
            p => precheck_server_hello_typed(p, self.key_epoch, self.max_envelope_bytes, server_hello)
        )
    }

    fn finish(self, server_hello: &[u8]) -> Result<SessionChannelEntry, i32> {
        let state = match self.state {
            SessionPendingState::Hqc(p) => {
                SessionChannelState::Hqc(p.finish(server_hello).map_err(error_to_code)?)
            }
            SessionPendingState::Frodo(p) => {
                SessionChannelState::Frodo(p.finish(server_hello).map_err(error_to_code)?)
            }
            SessionPendingState::Balanced(p) => {
                SessionChannelState::Balanced(p.finish(server_hello).map_err(error_to_code)?)
            }
            SessionPendingState::TurboMrae(p) => {
                SessionChannelState::TurboMrae(p.finish(server_hello).map_err(error_to_code)?)
            }
            SessionPendingState::TurboSwMrae(p) => {
                SessionChannelState::TurboSwMrae(p.finish(server_hello).map_err(error_to_code)?)
            }
            SessionPendingState::StreamAegis(p) => {
                SessionChannelState::StreamAegis(p.finish(server_hello).map_err(error_to_code)?)
            }
            SessionPendingState::XWing(p) => {
                SessionChannelState::XWing(p.finish(server_hello).map_err(error_to_code)?)
            }
            SessionPendingState::Cnsa2(p) => {
                SessionChannelState::Cnsa2(p.finish(server_hello).map_err(error_to_code)?)
            }
        };
        Ok(SessionChannelEntry {
            state: Some(state),
            is_initiator: true,
        })
    }
}

fn seal_frame_into_typed<S: EnvelopeSuite>(
    ch: &mut SessionChannel<S>,
    pt: &[u8],
    out: &mut [u8],
) -> Result<usize, (i32, usize)> {
    match ch.seal_frame_into(pt, out) {
        Ok(written) => Ok(written),
        Err(CtaiError::InvalidKeyLength) => {
            if let Ok(needed) = SessionChannel::<S>::frame_wire_len(pt.len())
                && out.len() < needed
            {
                return Err((CTAI_ERR_BUFFER_TOO_SMALL, needed));
            }
            Err((CTAI_ERR_INVALID_KEY_LENGTH, 0))
        }
        Err(err) => Err((error_to_code(err), 0)),
    }
}

fn open_frame_into_typed<S: EnvelopeSuite>(
    ch: &mut SessionChannel<S>,
    frame: &[u8],
    out: &mut [u8],
) -> Result<usize, (i32, usize)> {
    match ch.open_frame_into(frame, out) {
        Ok(written) => Ok(written),
        Err(CtaiError::InvalidKeyLength) => {
            if let Some(pt_len_bytes) = frame.get(36..40)
                && let Ok(arr) = <[u8; 4]>::try_from(pt_len_bytes)
            {
                let pt_len = u32::from_be_bytes(arr) as usize;
                if let Ok(expected_wire) = SessionChannel::<S>::frame_wire_len(pt_len)
                    && frame.len() == expected_wire
                    && out.len() < pt_len
                {
                    return Err((CTAI_ERR_BUFFER_TOO_SMALL, pt_len));
                }
            }
            Err((CTAI_ERR_INVALID_KEY_LENGTH, 0))
        }
        Err(err) => Err((error_to_code(err), 0)),
    }
}

fn initiate_pq_rekey_typed<S: EnvelopeSuite>(
    ch: &mut SessionChannel<S>,
    peer_ek_bytes: &[u8],
    policy: &MinimumPolicy,
) -> Result<(PendingPqRekey<S>, Vec<u8>), i32> {
    let peer_ek = parse_encapsulation_key::<S>(peer_ek_bytes).map_err(error_to_code)?;
    with_fast_drbg(|rng| {
        ch.initiate_pq_rekey(rng, &peer_ek, policy)
            .map_err(error_to_code)
    })
}

impl SessionChannelState {
    const fn suite_id(&self) -> u16 {
        match self {
            Self::Hqc(_) => 0x0101,
            Self::Frodo(_) => 0x0102,
            Self::Balanced(_) => 0x0103,
            Self::TurboMrae(_) => 0x0112,
            Self::TurboSwMrae(_) => 0x0113,
            Self::StreamAegis(_) => 0x0114,
            Self::XWing(_) => 0x0201,
            Self::Cnsa2(_) => 0x0301,
        }
    }

    fn session_id(&self) -> [u8; SESSION_ID_BYTES] {
        match_suite_enum!(SessionChannelState, self, ch => *ch.session_id())
    }

    fn pq_rekey_epoch(&self) -> u32 {
        match_suite_enum!(SessionChannelState, self, ch => ch.pq_rekey_epoch())
    }

    fn info(&self) -> (u32, u32, u64, u64) {
        let suite = u32::from(self.suite_id());
        match_suite_enum!(
            SessionChannelState,
            self,
            ch => (suite, ch.pq_rekey_epoch(), ch.tx_phase_generation(), ch.rx_phase_generation())
        )
    }

    fn frame_wire_len(&self, pt_len: usize) -> Result<u32, i32> {
        let len = match self {
            Self::Hqc(_) => SessionChannel::<CtaiSovereignMaxHqc>::frame_wire_len(pt_len),
            Self::Frodo(_) => SessionChannel::<CtaiSovereignMaxFrodo>::frame_wire_len(pt_len),
            Self::Balanced(_) => SessionChannel::<CtaiSovereignBalanced>::frame_wire_len(pt_len),
            Self::TurboMrae(_) => SessionChannel::<CtaiSovereignTurboMrae>::frame_wire_len(pt_len),
            Self::TurboSwMrae(_) => {
                SessionChannel::<CtaiSovereignTurboSwMrae>::frame_wire_len(pt_len)
            }
            Self::StreamAegis(_) => {
                SessionChannel::<CtaiSovereignStreamAegis>::frame_wire_len(pt_len)
            }
            Self::XWing(_) => SessionChannel::<CtaiInteropXWing>::frame_wire_len(pt_len),
            Self::Cnsa2(_) => SessionChannel::<Cnsa2Strict>::frame_wire_len(pt_len),
        }
        .map_err(error_to_code)?;
        u32::try_from(len).map_err(|_| CTAI_ERR_MALFORMED_HEADER)
    }
}

impl SessionChannelEntry {
    fn set_key_phase_limit(&mut self, limit: u64) -> Result<(), i32> {
        if !(MIN_SESSION_KEY_PHASE_FRAMES..=MAX_SESSION_KEY_PHASE_FRAMES).contains(&limit) {
            return Err(CTAI_ERR_MALFORMED_HEADER);
        }
        let state = self.state.take().ok_or(CTAI_ERR_STREAM_STATE_VIOLATION)?;
        let updated = match state {
            SessionChannelState::Hqc(ch) => {
                SessionChannelState::Hqc(ch.with_key_phase_limit(limit).map_err(error_to_code)?)
            }
            SessionChannelState::Frodo(ch) => {
                SessionChannelState::Frodo(ch.with_key_phase_limit(limit).map_err(error_to_code)?)
            }
            SessionChannelState::Balanced(ch) => SessionChannelState::Balanced(
                ch.with_key_phase_limit(limit).map_err(error_to_code)?,
            ),
            SessionChannelState::TurboMrae(ch) => SessionChannelState::TurboMrae(
                ch.with_key_phase_limit(limit).map_err(error_to_code)?,
            ),
            SessionChannelState::TurboSwMrae(ch) => SessionChannelState::TurboSwMrae(
                ch.with_key_phase_limit(limit).map_err(error_to_code)?,
            ),
            SessionChannelState::StreamAegis(ch) => SessionChannelState::StreamAegis(
                ch.with_key_phase_limit(limit).map_err(error_to_code)?,
            ),
            SessionChannelState::XWing(ch) => {
                SessionChannelState::XWing(ch.with_key_phase_limit(limit).map_err(error_to_code)?)
            }
            SessionChannelState::Cnsa2(ch) => {
                SessionChannelState::Cnsa2(ch.with_key_phase_limit(limit).map_err(error_to_code)?)
            }
        };
        self.state = Some(updated);
        Ok(())
    }

    fn frame_wire_len(&self, pt_len: usize) -> Result<u32, i32> {
        let state = self.state.as_ref().ok_or(CTAI_ERR_STREAM_STATE_VIOLATION)?;
        state.frame_wire_len(pt_len)
    }

    fn seal_frame_into(&mut self, pt: &[u8], out: &mut [u8]) -> Result<usize, (i32, usize)> {
        let state = self
            .state
            .as_mut()
            .ok_or((CTAI_ERR_STREAM_STATE_VIOLATION, 0))?;
        match_suite_enum!(SessionChannelState, state, ch => seal_frame_into_typed(ch, pt, out))
    }

    fn open_frame_into(&mut self, frame: &[u8], out: &mut [u8]) -> Result<usize, (i32, usize)> {
        let state = self
            .state
            .as_mut()
            .ok_or((CTAI_ERR_STREAM_STATE_VIOLATION, 0))?;
        match_suite_enum!(SessionChannelState, state, ch => open_frame_into_typed(ch, frame, out))
    }

    fn initiate_pq_rekey(
        &mut self,
        peer_ek_bytes: &[u8],
        policy: &MinimumPolicy,
    ) -> Result<(SessionPendingRekeyEntry, Vec<u8>), i32> {
        let state = self.state.as_mut().ok_or(CTAI_ERR_STREAM_STATE_VIOLATION)?;
        let sid = Zeroizing::new(state.session_id());
        let (rekey_state, wire) = match state {
            SessionChannelState::Hqc(ch) => {
                let (p, w) = initiate_pq_rekey_typed(ch, peer_ek_bytes, policy)?;
                (SessionPendingRekeyState::Hqc(p), w)
            }
            SessionChannelState::Frodo(ch) => {
                let (p, w) = initiate_pq_rekey_typed(ch, peer_ek_bytes, policy)?;
                (SessionPendingRekeyState::Frodo(p), w)
            }
            SessionChannelState::Balanced(ch) => {
                let (p, w) = initiate_pq_rekey_typed(ch, peer_ek_bytes, policy)?;
                (SessionPendingRekeyState::Balanced(p), w)
            }
            SessionChannelState::TurboMrae(ch) => {
                let (p, w) = initiate_pq_rekey_typed(ch, peer_ek_bytes, policy)?;
                (SessionPendingRekeyState::TurboMrae(p), w)
            }
            SessionChannelState::TurboSwMrae(ch) => {
                let (p, w) = initiate_pq_rekey_typed(ch, peer_ek_bytes, policy)?;
                (SessionPendingRekeyState::TurboSwMrae(p), w)
            }
            SessionChannelState::StreamAegis(ch) => {
                let (p, w) = initiate_pq_rekey_typed(ch, peer_ek_bytes, policy)?;
                (SessionPendingRekeyState::StreamAegis(p), w)
            }
            SessionChannelState::XWing(ch) => {
                let (p, w) = initiate_pq_rekey_typed(ch, peer_ek_bytes, policy)?;
                (SessionPendingRekeyState::XWing(p), w)
            }
            SessionChannelState::Cnsa2(ch) => {
                let (p, w) = initiate_pq_rekey_typed(ch, peer_ek_bytes, policy)?;
                (SessionPendingRekeyState::Cnsa2(p), w)
            }
        };
        Ok((
            SessionPendingRekeyEntry {
                state: rekey_state,
                session_id: sid,
            },
            wire,
        ))
    }

    fn apply_pq_rekey_expanded(
        &mut self,
        own_dk: &ExpandedKemState,
        rekey_wire: &[u8],
        policy: &MinimumPolicy,
    ) -> Result<(), i32> {
        let state = self.state.as_mut().ok_or(CTAI_ERR_STREAM_STATE_VIOLATION)?;
        match_suite_pair!(
            SessionChannelState,
            state,
            ExpandedKemState,
            own_dk,
            (ch, dk) => ch.apply_pq_rekey_expanded(dk, rekey_wire, policy).map_err(error_to_code),
            _ => Err(CTAI_ERR_INVALID_ARGUMENT)
        )
    }

    fn activate_pq_rekey(&mut self, pending: SessionPendingRekeyEntry) -> Result<(), i32> {
        let state = self.state.as_mut().ok_or(CTAI_ERR_STREAM_STATE_VIOLATION)?;
        match_suite_pair!(
            SessionChannelState,
            state,
            SessionPendingRekeyState,
            pending.state,
            (ch, p) => ch.activate_pq_rekey(p).map_err(error_to_code),
            _ => Err(CTAI_ERR_STREAM_STATE_VIOLATION)
        )
    }

    fn cancel_pending_pq_rekey(&mut self) -> Result<(), i32> {
        let state = self.state.as_mut().ok_or(CTAI_ERR_STREAM_STATE_VIOLATION)?;
        match_suite_enum!(SessionChannelState, state, ch => {
            ch.cancel_pending_pq_rekey();
            Ok(())
        })
    }

    fn info(&self) -> Result<(u32, u32, u64, u64), i32> {
        let state = self.state.as_ref().ok_or(CTAI_ERR_STREAM_STATE_VIOLATION)?;
        Ok(state.info())
    }
}

impl SessionPendingRekeyEntry {
    const fn suite_id(&self) -> u16 {
        match self.state {
            SessionPendingRekeyState::Hqc(_) => 0x0101,
            SessionPendingRekeyState::Frodo(_) => 0x0102,
            SessionPendingRekeyState::Balanced(_) => 0x0103,
            SessionPendingRekeyState::TurboMrae(_) => 0x0112,
            SessionPendingRekeyState::TurboSwMrae(_) => 0x0113,
            SessionPendingRekeyState::StreamAegis(_) => 0x0114,
            SessionPendingRekeyState::XWing(_) => 0x0201,
            SessionPendingRekeyState::Cnsa2(_) => 0x0301,
        }
    }

    fn rekey_epoch(&self) -> u32 {
        match_suite_enum!(SessionPendingRekeyState, &self.state, p => p.rekey_epoch())
    }
}

impl MerkleBatchState {
    fn header_wire(&self) -> &[u8] {
        match_suite_enum!(MerkleBatchState, self, b => b.header_wire())
    }

    fn leaf_count(&self) -> u32 {
        match_suite_enum!(MerkleBatchState, self, b => b.leaf_count())
    }

    fn extract_proof_wire(&self, leaf_index: usize) -> Result<Zeroizing<Vec<u8>>, i32> {
        let proof = match_suite_enum!(
            MerkleBatchState,
            self,
            b => b.extract_proof(leaf_index).map_err(error_to_code)?
        );
        let wire = proof.to_bytes().map_err(error_to_code)?;
        Ok(Zeroizing::new(wire))
    }
}

impl MerkleVerifiedRootState {
    fn verify_item_proof(&self, msg: &[u8], proof: &MerkleInclusionProof) -> Result<(), i32> {
        match_suite_enum!(
            MerkleVerifiedRootState,
            self,
            root => verify_merkle_item_proof(root, msg, proof).map_err(error_to_code)
        )
    }
}

fn session_initiate_typed<S: EnvelopeSuite>(
    policy: &MinimumPolicy,
    responder_ek_bytes: &[u8],
    aad: &[u8],
) -> Result<(PendingSessionInitiator<S>, Vec<u8>, u32), i32> {
    let ek = parse_encapsulation_key::<S>(responder_ek_bytes).map_err(error_to_code)?;
    let key_epoch = ek.key_epoch();
    let (pending, hello) = with_fast_drbg(|rng| {
        SessionChannel::<S>::initiate(rng, &ek, aad, policy).map_err(error_to_code)
    })?;
    Ok((pending, hello, key_epoch))
}

fn session_initiate_state(
    suite_id: u16,
    policy: &MinimumPolicy,
    responder_ek_bytes: &[u8],
    aad: &[u8],
) -> Result<(SessionPendingEntry, Vec<u8>), i32> {
    let (state, hello, key_epoch) = match suite_id {
        0x0101 => {
            let (p, h, e) =
                session_initiate_typed::<CtaiSovereignMaxHqc>(policy, responder_ek_bytes, aad)?;
            (SessionPendingState::Hqc(p), h, e)
        }
        0x0102 => {
            let (p, h, e) =
                session_initiate_typed::<CtaiSovereignMaxFrodo>(policy, responder_ek_bytes, aad)?;
            (SessionPendingState::Frodo(p), h, e)
        }
        0x0103 => {
            let (p, h, e) =
                session_initiate_typed::<CtaiSovereignBalanced>(policy, responder_ek_bytes, aad)?;
            (SessionPendingState::Balanced(p), h, e)
        }
        0x0112 => {
            let (p, h, e) =
                session_initiate_typed::<CtaiSovereignTurboMrae>(policy, responder_ek_bytes, aad)?;
            (SessionPendingState::TurboMrae(p), h, e)
        }
        0x0113 => {
            let (p, h, e) = session_initiate_typed::<CtaiSovereignTurboSwMrae>(
                policy,
                responder_ek_bytes,
                aad,
            )?;
            (SessionPendingState::TurboSwMrae(p), h, e)
        }
        0x0114 => {
            let (p, h, e) = session_initiate_typed::<CtaiSovereignStreamAegis>(
                policy,
                responder_ek_bytes,
                aad,
            )?;
            (SessionPendingState::StreamAegis(p), h, e)
        }
        0x0201 => {
            let (p, h, e) =
                session_initiate_typed::<CtaiInteropXWing>(policy, responder_ek_bytes, aad)?;
            (SessionPendingState::XWing(p), h, e)
        }
        0x0301 => {
            let (p, h, e) = session_initiate_typed::<Cnsa2Strict>(policy, responder_ek_bytes, aad)?;
            (SessionPendingState::Cnsa2(p), h, e)
        }
        _ => return Err(CTAI_ERR_INVALID_ARGUMENT),
    };
    Ok((
        SessionPendingEntry {
            state,
            key_epoch,
            max_envelope_bytes: policy.max_envelope_bytes,
        },
        hello,
    ))
}

fn session_accept_expanded_typed<S: EnvelopeSuite>(
    dk: &ExpandedDecapsulationKey<S>,
    client_hello: &[u8],
    aad: &[u8],
    policy: &MinimumPolicy,
) -> Result<(SessionChannel<S>, Vec<u8>), i32> {
    with_fast_drbg(|rng| {
        SessionChannel::<S>::accept_expanded(rng, dk, client_hello, aad, policy)
            .map_err(error_to_code)
    })
}

fn session_accept_expanded_state(
    suite_id: u16,
    key: &ExpandedKemState,
    client_hello: &[u8],
    aad: &[u8],
    policy: &MinimumPolicy,
) -> Result<(SessionChannelEntry, Vec<u8>), i32> {
    if key.suite_id() != suite_id {
        return Err(CTAI_ERR_INVALID_ARGUMENT);
    }
    let (state, server_hello) = match key {
        ExpandedKemState::Hqc(dk) => {
            let (c, h) = session_accept_expanded_typed(dk, client_hello, aad, policy)?;
            (SessionChannelState::Hqc(c), h)
        }
        ExpandedKemState::Frodo(dk) => {
            let (c, h) = session_accept_expanded_typed(dk, client_hello, aad, policy)?;
            (SessionChannelState::Frodo(c), h)
        }
        ExpandedKemState::Balanced(dk) => {
            let (c, h) = session_accept_expanded_typed(dk, client_hello, aad, policy)?;
            (SessionChannelState::Balanced(c), h)
        }
        ExpandedKemState::TurboMrae(dk) => {
            let (c, h) = session_accept_expanded_typed(dk, client_hello, aad, policy)?;
            (SessionChannelState::TurboMrae(c), h)
        }
        ExpandedKemState::TurboSwMrae(dk) => {
            let (c, h) = session_accept_expanded_typed(dk, client_hello, aad, policy)?;
            (SessionChannelState::TurboSwMrae(c), h)
        }
        ExpandedKemState::StreamAegis(dk) => {
            let (c, h) = session_accept_expanded_typed(dk, client_hello, aad, policy)?;
            (SessionChannelState::StreamAegis(c), h)
        }
        ExpandedKemState::XWing(dk) => {
            let (c, h) = session_accept_expanded_typed(dk, client_hello, aad, policy)?;
            (SessionChannelState::XWing(c), h)
        }
        ExpandedKemState::Cnsa2(dk) => {
            let (c, h) = session_accept_expanded_typed(dk, client_hello, aad, policy)?;
            (SessionChannelState::Cnsa2(c), h)
        }
    };
    Ok((
        SessionChannelEntry {
            state: Some(state),
            is_initiator: false,
        },
        server_hello,
    ))
}

fn merkle_sign_prepared_typed<S: EnvelopeSuite>(
    sk: &PreparedSigningKey<S>,
    msgs: &[&[u8]],
    aad: &[u8],
    policy: &MinimumPolicy,
) -> Result<MerkleBatchResult<S>, i32> {
    with_fast_drbg(|rng| {
        sign_merkle_batch_prepared(rng, sk, msgs, aad, policy).map_err(error_to_code)
    })
}

fn merkle_sign_prepared_state(
    suite_id: u16,
    key: &PreparedSigState,
    msgs: &[&[u8]],
    aad: &[u8],
    policy: &MinimumPolicy,
) -> Result<MerkleBatchState, i32> {
    if key.suite_id() != suite_id {
        return Err(CTAI_ERR_INVALID_ARGUMENT);
    }
    match key {
        PreparedSigState::Hqc(sk) => Ok(MerkleBatchState::Hqc(merkle_sign_prepared_typed(
            sk, msgs, aad, policy,
        )?)),
        PreparedSigState::Frodo(sk) => Ok(MerkleBatchState::Frodo(merkle_sign_prepared_typed(
            sk, msgs, aad, policy,
        )?)),
        PreparedSigState::Balanced(sk) => Ok(MerkleBatchState::Balanced(
            merkle_sign_prepared_typed(sk, msgs, aad, policy)?,
        )),
        PreparedSigState::TurboMrae(sk) => Ok(MerkleBatchState::TurboMrae(
            merkle_sign_prepared_typed(sk, msgs, aad, policy)?,
        )),
        PreparedSigState::TurboSwMrae(sk) => Ok(MerkleBatchState::TurboSwMrae(
            merkle_sign_prepared_typed(sk, msgs, aad, policy)?,
        )),
        PreparedSigState::StreamAegis(sk) => Ok(MerkleBatchState::StreamAegis(
            merkle_sign_prepared_typed(sk, msgs, aad, policy)?,
        )),
        PreparedSigState::XWing(sk) => Ok(MerkleBatchState::XWing(merkle_sign_prepared_typed(
            sk, msgs, aad, policy,
        )?)),
        PreparedSigState::Cnsa2(sk) => Ok(MerkleBatchState::Cnsa2(merkle_sign_prepared_typed(
            sk, msgs, aad, policy,
        )?)),
    }
}

fn merkle_verify_header_typed<S: EnvelopeSuite>(
    sender_vk_bytes: &[u8],
    header_wire: &[u8],
    aad: &[u8],
    policy: &MinimumPolicy,
) -> Result<VerifiedMerkleRoot<S>, i32> {
    let vk = parse_verifying_key::<S>(sender_vk_bytes).map_err(error_to_code)?;
    verify_merkle_batch_header(&vk, header_wire, aad, policy).map_err(error_to_code)
}

fn merkle_verify_header_state(
    suite_id: u16,
    sender_vk_bytes: &[u8],
    header_wire: &[u8],
    aad: &[u8],
    policy: &MinimumPolicy,
) -> Result<MerkleVerifiedRootState, i32> {
    match suite_id {
        0x0101 => Ok(MerkleVerifiedRootState::Hqc(merkle_verify_header_typed::<
            CtaiSovereignMaxHqc,
        >(
            sender_vk_bytes,
            header_wire,
            aad,
            policy,
        )?)),
        0x0102 => Ok(MerkleVerifiedRootState::Frodo(
            merkle_verify_header_typed::<CtaiSovereignMaxFrodo>(
                sender_vk_bytes,
                header_wire,
                aad,
                policy,
            )?,
        )),
        0x0103 => Ok(MerkleVerifiedRootState::Balanced(
            merkle_verify_header_typed::<CtaiSovereignBalanced>(
                sender_vk_bytes,
                header_wire,
                aad,
                policy,
            )?,
        )),
        0x0112 => Ok(MerkleVerifiedRootState::TurboMrae(
            merkle_verify_header_typed::<CtaiSovereignTurboMrae>(
                sender_vk_bytes,
                header_wire,
                aad,
                policy,
            )?,
        )),
        0x0113 => Ok(MerkleVerifiedRootState::TurboSwMrae(
            merkle_verify_header_typed::<CtaiSovereignTurboSwMrae>(
                sender_vk_bytes,
                header_wire,
                aad,
                policy,
            )?,
        )),
        0x0114 => Ok(MerkleVerifiedRootState::StreamAegis(
            merkle_verify_header_typed::<CtaiSovereignStreamAegis>(
                sender_vk_bytes,
                header_wire,
                aad,
                policy,
            )?,
        )),
        0x0201 => Ok(MerkleVerifiedRootState::XWing(
            merkle_verify_header_typed::<CtaiInteropXWing>(
                sender_vk_bytes,
                header_wire,
                aad,
                policy,
            )?,
        )),
        0x0301 => Ok(MerkleVerifiedRootState::Cnsa2(
            merkle_verify_header_typed::<Cnsa2Strict>(sender_vk_bytes, header_wire, aad, policy)?,
        )),
        _ => Err(CTAI_ERR_INVALID_ARGUMENT),
    }
}

#[allow(unsafe_code)]
fn read_merkle_messages<'a>(
    msg_ptrs_ptr: *const usize,
    msg_lens_ptr: *const usize,
    msg_count: usize,
) -> Result<Vec<&'a [u8]>, i32> {
    if msg_count == 0 || msg_count > MAX_MERKLE_BATCH_ITEMS {
        return Err(CTAI_ERR_MALFORMED_HEADER);
    }
    if msg_ptrs_ptr.is_null() || msg_lens_ptr.is_null() {
        return Err(CTAI_ERR_NULL_POINTER);
    }
    let array_bytes = msg_count
        .checked_mul(core::mem::size_of::<usize>())
        .ok_or(CTAI_ERR_INVALID_ARGUMENT)?;
    if array_bytes > isize::MAX as usize
        || (msg_ptrs_ptr as usize).checked_add(array_bytes).is_none()
        || (msg_lens_ptr as usize).checked_add(array_bytes).is_none()
    {
        return Err(CTAI_ERR_INVALID_ARGUMENT);
    }

    let mut msgs = Vec::with_capacity(msg_count);
    let mut total_bytes: usize = 0;
    for i in 0..msg_count {
        // SAFETY: `msg_ptrs_ptr` and `msg_lens_ptr` are non-null and valid for `msg_count` elements.
        let (ptr_val, len_val) = unsafe {
            (
                core::ptr::read_unaligned(msg_ptrs_ptr.add(i)),
                core::ptr::read_unaligned(msg_lens_ptr.add(i)),
            )
        };
        total_bytes = total_bytes
            .checked_add(len_val)
            .ok_or(CTAI_ERR_INVALID_ARGUMENT)?;
        if total_bytes > MAX_MERKLE_BATCH_AGGREGATE_BYTES {
            return Err(CTAI_ERR_INVALID_ARGUMENT);
        }
        let slice = read_slice(ptr_val as *const u8, len_val)?;
        msgs.push(slice);
    }
    Ok(msgs)
}

#[cfg(target_arch = "wasm32")]
thread_local! {
    static WASM_SESSION_PENDING: RefCell<SlabTable<Box<SessionPendingEntry>>> =
        const { RefCell::new(SlabTable::new()) };
    static WASM_SESSION_CHANNELS: RefCell<SlabTable<Box<SessionChannelEntry>>> =
        const { RefCell::new(SlabTable::new()) };
    static WASM_SESSION_CHANNELS_DEFERRED_FREE: RefCell<Vec<u32>> =
        const { RefCell::new(Vec::new()) };
    static WASM_SESSION_PENDING_REKEYS: RefCell<SlabTable<Box<SessionPendingRekeyEntry>>> =
        const { RefCell::new(SlabTable::new()) };
    static WASM_MERKLE_BATCHES: RefCell<SlabTable<Arc<MerkleBatchState>>> =
        const { RefCell::new(SlabTable::new()) };
    static WASM_MERKLE_ROOTS: RefCell<SlabTable<Arc<MerkleVerifiedRootState>>> =
        const { RefCell::new(SlabTable::new()) };
}

#[cfg(target_arch = "wasm32")]
fn insert_session_pending(entry: Box<SessionPendingEntry>) -> Result<u32, i32> {
    WASM_SESSION_PENDING.with(|cell| {
        let mut table = cell
            .try_borrow_mut()
            .map_err(|_| CTAI_ERR_STREAM_STATE_VIOLATION)?;
        table.insert(entry, CTAI_ERR_STREAM_STATE_VIOLATION)
    })
}

#[cfg(target_arch = "wasm32")]
fn take_session_pending_if_prechecked(
    handle: u32,
    server_hello: &[u8],
) -> Result<Box<SessionPendingEntry>, i32> {
    WASM_SESSION_PENDING.with(|cell| {
        let mut table = cell
            .try_borrow_mut()
            .map_err(|_| CTAI_ERR_STREAM_STATE_VIOLATION)?;
        let entry = table.get(handle).ok_or(CTAI_ERR_STREAM_STATE_VIOLATION)?;
        entry.precheck_server_hello(server_hello)?;
        table.remove(handle).ok_or(CTAI_ERR_STREAM_STATE_VIOLATION)
    })
}

#[cfg(target_arch = "wasm32")]
fn free_session_pending(handle: u32) {
    if handle == 0 {
        return;
    }
    let removed = WASM_SESSION_PENDING.with(|cell| {
        cell.try_borrow_mut()
            .ok()
            .and_then(|mut table| table.remove(handle))
    });
    drop(removed);
}

#[cfg(target_arch = "wasm32")]
fn insert_session_channel(entry: Box<SessionChannelEntry>) -> Result<u32, i32> {
    let (res, deferred_removed) = WASM_SESSION_CHANNELS.with(|cell| {
        let mut table = match cell.try_borrow_mut() {
            Ok(t) => t,
            Err(_) => return (Err(CTAI_ERR_STREAM_STATE_VIOLATION), Vec::new()),
        };
        let deferred_removed =
            WASM_SESSION_CHANNELS_DEFERRED_FREE.with(|q| drain_deferred_frees(&mut table, q));
        let inserted = table.insert(entry, CTAI_ERR_STREAM_STATE_VIOLATION);
        (inserted, deferred_removed)
    });
    drop(deferred_removed);
    res
}

#[cfg(target_arch = "wasm32")]
fn with_session_channel_mut<R>(
    handle: u32,
    f: impl FnOnce(&mut SessionChannelEntry) -> R,
) -> Result<R, i32> {
    WASM_SESSION_CHANNELS.with(|cell| {
        WASM_SESSION_CHANNELS_DEFERRED_FREE.with(|q| flush_deferred_frees(cell, q));
    });
    let res = WASM_SESSION_CHANNELS.with(|cell| {
        let mut table = cell
            .try_borrow_mut()
            .map_err(|_| CTAI_ERR_STREAM_STATE_VIOLATION)?;
        let ch = table
            .get_mut(handle)
            .ok_or(CTAI_ERR_STREAM_STATE_VIOLATION)?;
        Ok(f(ch))
    });
    WASM_SESSION_CHANNELS.with(|cell| {
        WASM_SESSION_CHANNELS_DEFERRED_FREE.with(|q| flush_deferred_frees(cell, q));
    });
    res
}

#[cfg(target_arch = "wasm32")]
fn with_session_channel_ref<R>(
    handle: u32,
    f: impl FnOnce(&SessionChannelEntry) -> R,
) -> Result<R, i32> {
    WASM_SESSION_CHANNELS.with(|cell| {
        WASM_SESSION_CHANNELS_DEFERRED_FREE.with(|q| flush_deferred_frees(cell, q));
    });
    WASM_SESSION_CHANNELS.with(|cell| {
        let table = cell
            .try_borrow()
            .map_err(|_| CTAI_ERR_STREAM_STATE_VIOLATION)?;
        let ch = table.get(handle).ok_or(CTAI_ERR_STREAM_STATE_VIOLATION)?;
        Ok(f(ch))
    })
}

#[cfg(target_arch = "wasm32")]
fn free_session_channel(handle: u32) {
    WASM_SESSION_CHANNELS.with(|cell| {
        WASM_SESSION_CHANNELS_DEFERRED_FREE.with(|q| free_or_defer(cell, q, handle));
    });
}

#[cfg(target_arch = "wasm32")]
fn insert_session_pending_rekey(entry: Box<SessionPendingRekeyEntry>) -> Result<u32, i32> {
    WASM_SESSION_PENDING_REKEYS.with(|cell| {
        let mut table = cell
            .try_borrow_mut()
            .map_err(|_| CTAI_ERR_STREAM_STATE_VIOLATION)?;
        table.insert(entry, CTAI_ERR_STREAM_STATE_VIOLATION)
    })
}

#[cfg(target_arch = "wasm32")]
fn take_session_pending_rekey_matching(
    handle: u32,
    expected_suite: u16,
    expected_sid: &[u8; SESSION_ID_BYTES],
    expected_epoch: u32,
) -> Result<Box<SessionPendingRekeyEntry>, i32> {
    WASM_SESSION_PENDING_REKEYS.with(|cell| {
        let mut table = cell
            .try_borrow_mut()
            .map_err(|_| CTAI_ERR_STREAM_STATE_VIOLATION)?;
        let entry = table.get(handle).ok_or(CTAI_ERR_STREAM_STATE_VIOLATION)?;
        if entry.suite_id() != expected_suite
            || &*entry.session_id != expected_sid
            || entry.rekey_epoch() != expected_epoch
        {
            return Err(CTAI_ERR_STREAM_STATE_VIOLATION);
        }
        table.remove(handle).ok_or(CTAI_ERR_STREAM_STATE_VIOLATION)
    })
}

#[cfg(target_arch = "wasm32")]
fn free_session_pending_rekey(handle: u32) {
    if handle == 0 {
        return;
    }
    let removed = WASM_SESSION_PENDING_REKEYS.with(|cell| {
        cell.try_borrow_mut()
            .ok()
            .and_then(|mut table| table.remove(handle))
    });
    drop(removed);
}

#[cfg(target_arch = "wasm32")]
fn insert_merkle_batch(batch: MerkleBatchState) -> Result<u32, i32> {
    WASM_MERKLE_BATCHES.with(|cell| {
        let mut table = cell
            .try_borrow_mut()
            .map_err(|_| CTAI_ERR_INVALID_ARGUMENT)?;
        table.insert(Arc::new(batch), CTAI_ERR_INVALID_ARGUMENT)
    })
}

#[cfg(target_arch = "wasm32")]
fn get_merkle_batch(handle: u32) -> Result<Arc<MerkleBatchState>, i32> {
    WASM_MERKLE_BATCHES.with(|cell| {
        let table = cell.try_borrow().map_err(|_| CTAI_ERR_INVALID_ARGUMENT)?;
        table.get(handle).cloned().ok_or(CTAI_ERR_INVALID_ARGUMENT)
    })
}

#[cfg(target_arch = "wasm32")]
fn free_merkle_batch(handle: u32) {
    if handle == 0 {
        return;
    }
    let removed = WASM_MERKLE_BATCHES.with(|cell| {
        cell.try_borrow_mut()
            .ok()
            .and_then(|mut table| table.remove(handle))
    });
    drop(removed);
}

#[cfg(target_arch = "wasm32")]
fn insert_merkle_root(root: MerkleVerifiedRootState) -> Result<u32, i32> {
    WASM_MERKLE_ROOTS.with(|cell| {
        let mut table = cell
            .try_borrow_mut()
            .map_err(|_| CTAI_ERR_INVALID_ARGUMENT)?;
        table.insert(Arc::new(root), CTAI_ERR_INVALID_ARGUMENT)
    })
}

#[cfg(target_arch = "wasm32")]
fn get_merkle_root(handle: u32) -> Result<Arc<MerkleVerifiedRootState>, i32> {
    WASM_MERKLE_ROOTS.with(|cell| {
        let table = cell.try_borrow().map_err(|_| CTAI_ERR_INVALID_ARGUMENT)?;
        table.get(handle).cloned().ok_or(CTAI_ERR_INVALID_ARGUMENT)
    })
}

#[cfg(target_arch = "wasm32")]
fn free_merkle_root(handle: u32) {
    if handle == 0 {
        return;
    }
    let removed = WASM_MERKLE_ROOTS.with(|cell| {
        cell.try_borrow_mut()
            .ok()
            .and_then(|mut table| table.remove(handle))
    });
    drop(removed);
}

#[cfg(not(target_arch = "wasm32"))]
type SessionChannelHandleEntry = Arc<Mutex<Box<SessionChannelEntry>>>;

#[cfg(not(target_arch = "wasm32"))]
static SESSION_PENDING: Mutex<HandleTable<Box<SessionPendingEntry>>> =
    Mutex::new(HandleTable::new());
#[cfg(not(target_arch = "wasm32"))]
static SESSION_CHANNELS: Mutex<HandleTable<SessionChannelHandleEntry>> =
    Mutex::new(HandleTable::new());
#[cfg(not(target_arch = "wasm32"))]
static SESSION_PENDING_REKEYS: Mutex<HandleTable<Box<SessionPendingRekeyEntry>>> =
    Mutex::new(HandleTable::new());
#[cfg(not(target_arch = "wasm32"))]
static MERKLE_BATCHES: Mutex<HandleTable<Arc<MerkleBatchState>>> = Mutex::new(HandleTable::new());
#[cfg(not(target_arch = "wasm32"))]
static MERKLE_ROOTS: Mutex<HandleTable<Arc<MerkleVerifiedRootState>>> =
    Mutex::new(HandleTable::new());

#[cfg(not(target_arch = "wasm32"))]
fn insert_session_pending(entry: Box<SessionPendingEntry>) -> Result<u32, i32> {
    let mut table = lock_table(&SESSION_PENDING);
    table.insert(entry)
}

#[cfg(not(target_arch = "wasm32"))]
fn take_session_pending_if_prechecked(
    handle: u32,
    server_hello: &[u8],
) -> Result<Box<SessionPendingEntry>, i32> {
    if handle == 0 {
        return Err(CTAI_ERR_STREAM_STATE_VIOLATION);
    }
    let mut table = lock_table(&SESSION_PENDING);
    let entry = table
        .entries
        .get(&handle)
        .ok_or(CTAI_ERR_STREAM_STATE_VIOLATION)?;
    entry.precheck_server_hello(server_hello)?;
    table
        .entries
        .remove(&handle)
        .ok_or(CTAI_ERR_STREAM_STATE_VIOLATION)
}

#[cfg(not(target_arch = "wasm32"))]
fn free_session_pending(handle: u32) {
    if handle == 0 {
        return;
    }
    let removed = {
        let mut table = lock_table(&SESSION_PENDING);
        table.entries.remove(&handle)
    };
    drop(removed);
}

#[cfg(not(target_arch = "wasm32"))]
fn insert_session_channel(entry: Box<SessionChannelEntry>) -> Result<u32, i32> {
    let wrapped = Arc::new(Mutex::new(entry));
    let mut table = lock_table(&SESSION_CHANNELS);
    table.insert(wrapped)
}

#[cfg(not(target_arch = "wasm32"))]
fn with_session_channel_mut<R>(
    handle: u32,
    f: impl FnOnce(&mut SessionChannelEntry) -> R,
) -> Result<R, i32> {
    let entry = get_handle(&SESSION_CHANNELS, handle)?;
    let mut ch = match entry.lock() {
        Ok(guard) => guard,
        Err(poisoned) => {
            drop(poisoned);
            remove_handle_if_same(&SESSION_CHANNELS, handle, &entry);
            return Err(CTAI_ERR_STREAM_STATE_VIOLATION);
        }
    };
    Ok(f(&mut ch))
}

#[cfg(not(target_arch = "wasm32"))]
fn with_session_channel_ref<R>(
    handle: u32,
    f: impl FnOnce(&SessionChannelEntry) -> R,
) -> Result<R, i32> {
    with_session_channel_mut(handle, |entry| f(entry))
}

#[cfg(not(target_arch = "wasm32"))]
fn free_session_channel(handle: u32) {
    if handle == 0 {
        return;
    }
    let removed = {
        let mut table = lock_table(&SESSION_CHANNELS);
        table.entries.remove(&handle)
    };
    drop(removed);
}

#[cfg(not(target_arch = "wasm32"))]
fn insert_session_pending_rekey(entry: Box<SessionPendingRekeyEntry>) -> Result<u32, i32> {
    let mut table = lock_table(&SESSION_PENDING_REKEYS);
    table.insert(entry)
}

#[cfg(not(target_arch = "wasm32"))]
fn take_session_pending_rekey_matching(
    handle: u32,
    expected_suite: u16,
    expected_sid: &[u8; SESSION_ID_BYTES],
    expected_epoch: u32,
) -> Result<Box<SessionPendingRekeyEntry>, i32> {
    if handle == 0 {
        return Err(CTAI_ERR_STREAM_STATE_VIOLATION);
    }
    let mut table = lock_table(&SESSION_PENDING_REKEYS);
    let entry = table
        .entries
        .get(&handle)
        .ok_or(CTAI_ERR_STREAM_STATE_VIOLATION)?;
    if entry.suite_id() != expected_suite
        || &*entry.session_id != expected_sid
        || entry.rekey_epoch() != expected_epoch
    {
        return Err(CTAI_ERR_STREAM_STATE_VIOLATION);
    }
    table
        .entries
        .remove(&handle)
        .ok_or(CTAI_ERR_STREAM_STATE_VIOLATION)
}

#[cfg(not(target_arch = "wasm32"))]
fn free_session_pending_rekey(handle: u32) {
    if handle == 0 {
        return;
    }
    let removed = {
        let mut table = lock_table(&SESSION_PENDING_REKEYS);
        table.entries.remove(&handle)
    };
    drop(removed);
}

#[cfg(not(target_arch = "wasm32"))]
fn insert_merkle_batch(batch: MerkleBatchState) -> Result<u32, i32> {
    let mut table = lock_table(&MERKLE_BATCHES);
    table
        .insert(Arc::new(batch))
        .map_err(|_| CTAI_ERR_INVALID_ARGUMENT)
}

#[cfg(not(target_arch = "wasm32"))]
fn get_merkle_batch(handle: u32) -> Result<Arc<MerkleBatchState>, i32> {
    if handle == 0 {
        return Err(CTAI_ERR_INVALID_ARGUMENT);
    }
    let table = lock_table(&MERKLE_BATCHES);
    table
        .entries
        .get(&handle)
        .cloned()
        .ok_or(CTAI_ERR_INVALID_ARGUMENT)
}

#[cfg(not(target_arch = "wasm32"))]
fn free_merkle_batch(handle: u32) {
    if handle == 0 {
        return;
    }
    let removed = {
        let mut table = lock_table(&MERKLE_BATCHES);
        table.entries.remove(&handle)
    };
    drop(removed);
}

#[cfg(not(target_arch = "wasm32"))]
fn insert_merkle_root(root: MerkleVerifiedRootState) -> Result<u32, i32> {
    let mut table = lock_table(&MERKLE_ROOTS);
    table
        .insert(Arc::new(root))
        .map_err(|_| CTAI_ERR_INVALID_ARGUMENT)
}

#[cfg(not(target_arch = "wasm32"))]
fn get_merkle_root(handle: u32) -> Result<Arc<MerkleVerifiedRootState>, i32> {
    if handle == 0 {
        return Err(CTAI_ERR_INVALID_ARGUMENT);
    }
    let table = lock_table(&MERKLE_ROOTS);
    table
        .entries
        .get(&handle)
        .cloned()
        .ok_or(CTAI_ERR_INVALID_ARGUMENT)
}

#[cfg(not(target_arch = "wasm32"))]
fn free_merkle_root(handle: u32) {
    if handle == 0 {
        return;
    }
    let removed = {
        let mut table = lock_table(&MERKLE_ROOTS);
        table.entries.remove(&handle)
    };
    drop(removed);
}

fn inspect_header_impl(envelope: &[u8]) -> Result<(u16, u8, u16, u32), CtaiError> {
    if envelope.len() < 16 {
        return Err(CtaiError::MalformedHeader);
    }
    let (magic, rest) = envelope.split_at(4);
    if magic != MAGIC {
        return Err(CtaiError::MalformedHeader);
    }
    let (&version, rest) = rest.split_first().ok_or(CtaiError::MalformedHeader)?;
    if version != VERSION_V1 {
        return Err(CtaiError::UnsupportedVersion);
    }
    let (&env_type_raw, rest) = rest.split_first().ok_or(CtaiError::MalformedHeader)?;
    let envelope_type = EnvelopeType::from_u8(env_type_raw)?;

    let (suite_bytes, rest) = rest.split_at(2);
    let suite_arr: [u8; 2] = suite_bytes
        .try_into()
        .map_err(|_| CtaiError::MalformedHeader)?;
    let suite_id = SuiteId::from_u16(u16::from_be_bytes(suite_arr))?;

    let (epoch_bytes, rest) = rest.split_at(4);
    let epoch_arr: [u8; 4] = epoch_bytes
        .try_into()
        .map_err(|_| CtaiError::MalformedHeader)?;
    let key_epoch = u32::from_be_bytes(epoch_arr);

    let (flags_bytes, rest) = rest.split_at(2);
    let flags_arr: [u8; 2] = flags_bytes
        .try_into()
        .map_err(|_| CtaiError::MalformedHeader)?;
    let flags = u16::from_be_bytes(flags_arr);
    if (flags & !envelope_type.allowed_flags_mask()) != 0 {
        return Err(CtaiError::MalformedHeader);
    }

    let (ext_len_bytes, rest) = rest.split_at(2);
    let ext_len_arr: [u8; 2] = ext_len_bytes
        .try_into()
        .map_err(|_| CtaiError::MalformedHeader)?;
    let ext_len = usize::from(u16::from_be_bytes(ext_len_arr));
    if ext_len > MAX_HEADER_EXT_BYTES || rest.len() < ext_len {
        return Err(CtaiError::MalformedHeader);
    }
    let (ext_bytes, _) = rest.split_at(ext_len);
    let _ = parse_tlvs(ext_bytes)?;

    Ok((suite_id as u16, envelope_type as u8, flags, key_epoch))
}

// ---------------------------------------------------------------------------
// Exported WASM C-ABI Entry Points
// ---------------------------------------------------------------------------

/// Returns a pointer to the static UTF-8 library version bytes (not NUL-terminated).
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub extern "C" fn ctai_wasm_version_ptr() -> *const u8 {
    PKG_VERSION_BYTES.as_ptr()
}

/// Returns the byte length of the static UTF-8 library version string.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub extern "C" fn ctai_wasm_version_len() -> usize {
    PKG_VERSION_BYTES.len()
}

/// Allocates `len` zero-initialized bytes in WASM linear memory. Returns NULL on `len == 0` or OOM.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub extern "C" fn ctai_wasm_alloc(len: usize) -> *mut u8 {
    catch_unwind(|| alloc_boxed_slice(len)).unwrap_or(core::ptr::null_mut())
}

/// Cryptographically zeroizes `[0..len]` and frees an allocation created by `ctai_wasm_alloc`
/// or returned from any `ctai_wasm_*` call. Safe no-op on NULL or `len == 0`.
///
/// # Safety
/// If `ptr` is non-null and `len > 0`, `ptr` must point to a live `len`-byte allocation previously
/// returned by `ctai_wasm_alloc` or a `ctai_wasm_*` output slot and must not have been freed.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ctai_wasm_dealloc_zeroize(ptr: *mut u8, len: usize) {
    let _ = catch_unwind(AssertUnwindSafe(|| dealloc_boxed_slice_zeroize(ptr, len)));
}

/// Alias of [`ctai_wasm_dealloc_zeroize`] that cryptographically zeroizes and frees an output buffer.
///
/// # Safety
/// Same safety preconditions as [`ctai_wasm_dealloc_zeroize`].
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ctai_wasm_free_buf(ptr: *mut u8, len: usize) {
    // SAFETY: Caller upholds `ctai_wasm_dealloc_zeroize` pointer/length preconditions.
    unsafe { ctai_wasm_dealloc_zeroize(ptr, len) };
}

/// Returns a pointer to the reusable 65,536-byte thread-local WASM scratch buffer.
///
/// Call [`ctai_wasm_scratch_zeroize`] after every operation that places plaintext or sensitive
/// bytes into the scratch buffer.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub extern "C" fn ctai_wasm_scratch_ptr() -> *mut u8 {
    catch_unwind(|| SCRATCH.with(ScratchStorage::ptr)).unwrap_or(core::ptr::null_mut())
}

/// Returns the byte length of the reusable WASM scratch buffer (`65_536`).
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub extern "C" fn ctai_wasm_scratch_len() -> usize {
    SCRATCH_BYTES
}

/// Cryptographically wipes the reusable 64 KiB WASM scratch buffer with zeros.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub extern "C" fn ctai_wasm_scratch_zeroize() {
    let _ = catch_unwind(|| SCRATCH.with(ScratchStorage::zeroize));
}

/// Generates a fresh 64-byte KEM seed (`out_seed_ptr`) and canonical wire `EncapsulationKey`
/// (`out_ek_ptr_slot`, `out_ek_len_slot`) bound to `epoch`.
///
/// # Safety
/// `out_seed_ptr` must be writable for 64 bytes, and `out_ek_ptr_slot` / `out_ek_len_slot` must
/// be writable `usize` output slots.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ctai_wasm_kem_keygen(
    suite_id: u16,
    epoch: u32,
    out_seed_ptr: *mut u8,
    out_ek_ptr_slot: *mut usize,
    out_ek_len_slot: *mut usize,
) -> i32 {
    run_ffi(|| {
        check_distinct_out_ranges(&[
            opt_out_range(out_seed_ptr, SEED_BYTES),
            opt_out_range(out_ek_ptr_slot, 1),
            opt_out_range(out_ek_len_slot, 1),
        ])?;
        clear_opt_seed_64(out_seed_ptr);
        clear_out_slots(out_ek_ptr_slot, out_ek_len_slot);
        if out_seed_ptr.is_null() {
            return Err(CTAI_ERR_NULL_POINTER);
        }
        require_out_slots(out_ek_ptr_slot, out_ek_len_slot)?;
        dispatch_suite!(
            suite_id,
            kem_keygen_impl,
            epoch,
            out_seed_ptr,
            out_ek_ptr_slot,
            out_ek_len_slot
        )
    })
}

/// Generates a fresh 64-byte signing seed (`out_seed_ptr`) and canonical wire `VerifyingKey`
/// (`out_vk_ptr_slot`, `out_vk_len_slot`) bound to `epoch`.
///
/// # Safety
/// `out_seed_ptr` must be writable for 64 bytes, and `out_vk_ptr_slot` / `out_vk_len_slot` must
/// be writable `usize` output slots.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ctai_wasm_sig_keygen(
    suite_id: u16,
    epoch: u32,
    out_seed_ptr: *mut u8,
    out_vk_ptr_slot: *mut usize,
    out_vk_len_slot: *mut usize,
) -> i32 {
    run_ffi(|| {
        check_distinct_out_ranges(&[
            opt_out_range(out_seed_ptr, SEED_BYTES),
            opt_out_range(out_vk_ptr_slot, 1),
            opt_out_range(out_vk_len_slot, 1),
        ])?;
        clear_opt_seed_64(out_seed_ptr);
        clear_out_slots(out_vk_ptr_slot, out_vk_len_slot);
        if out_seed_ptr.is_null() {
            return Err(CTAI_ERR_NULL_POINTER);
        }
        require_out_slots(out_vk_ptr_slot, out_vk_len_slot)?;
        dispatch_suite!(
            suite_id,
            sig_keygen_impl,
            epoch,
            out_seed_ptr,
            out_vk_ptr_slot,
            out_vk_len_slot
        )
    })
}

/// Seals a `0x01 SingleRecip` envelope with optional inner `StE` sender signature.
///
/// # Safety
/// Non-null input pointers must be valid for their declared byte lengths (64 bytes for
/// `sender_seed_ptr`), and `out_ptr_slot` / `out_len_slot` must be writable `usize` slots.
#[allow(unsafe_code, clippy::too_many_arguments)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ctai_wasm_seal(
    suite_id: u16,
    policy_preset: u32,
    min_epoch: u32,
    req_sig: u8,
    recip_ek_ptr: *const u8,
    recip_ek_len: usize,
    sender_seed_ptr: *const u8,
    sender_epoch: u32,
    pt_ptr: *const u8,
    pt_len: usize,
    aad_ptr: *const u8,
    aad_len: usize,
    out_ptr_slot: *mut usize,
    out_len_slot: *mut usize,
) -> i32 {
    run_ffi(|| {
        prepare_out_slots(out_ptr_slot, out_len_slot)?;
        let policy = build_policy(policy_preset, min_epoch, req_sig)?;
        if recip_ek_ptr.is_null() {
            return Err(CTAI_ERR_NULL_POINTER);
        }
        let recip_ek = read_slice(recip_ek_ptr, recip_ek_len)?;
        let sender_seed = read_opt_seed_64(sender_seed_ptr)?;
        let pt = read_slice(pt_ptr, pt_len)?;
        let aad = read_slice(aad_ptr, aad_len)?;
        dispatch_suite!(
            suite_id,
            seal_impl,
            &policy,
            recip_ek,
            sender_seed,
            sender_epoch,
            pt,
            aad,
            out_ptr_slot,
            out_len_slot
        )
    })
}

/// Opens and authenticates a `0x01 SingleRecip` envelope.
///
/// # Safety
/// `recip_seed_ptr` must be readable for 64 bytes, other non-null input pointers must be valid for
/// their declared lengths, and `out_ptr_slot` / `out_len_slot` must be writable `usize` slots.
#[allow(unsafe_code, clippy::too_many_arguments)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ctai_wasm_open(
    suite_id: u16,
    policy_preset: u32,
    min_epoch: u32,
    req_sig: u8,
    recip_seed_ptr: *const u8,
    recip_epoch: u32,
    exp_vk_ptr: *const u8,
    exp_vk_len: usize,
    env_ptr: *const u8,
    env_len: usize,
    aad_ptr: *const u8,
    aad_len: usize,
    out_ptr_slot: *mut usize,
    out_len_slot: *mut usize,
) -> i32 {
    run_ffi(|| {
        prepare_out_slots(out_ptr_slot, out_len_slot)?;
        let policy = build_policy(policy_preset, min_epoch, req_sig)?;
        let recip_seed = read_seed_64(recip_seed_ptr)?;
        let exp_vk = read_opt_slice(exp_vk_ptr, exp_vk_len)?;
        let env = read_slice(env_ptr, env_len)?;
        let aad = read_slice(aad_ptr, aad_len)?;
        dispatch_suite!(
            suite_id,
            open_impl,
            &policy,
            recip_seed,
            recip_epoch,
            exp_vk,
            env,
            aad,
            out_ptr_slot,
            out_len_slot
        )
    })
}

/// Seals a `0x02 MultiRecip` envelope using length-prefixed packed recipient EKs:
/// `[u32le(count), (u32le(len_i) || ek_i)...]`.
///
/// # Safety
/// Non-null input pointers must be valid for their declared byte lengths (64 bytes for
/// `sender_seed_ptr`), and `out_ptr_slot` / `out_len_slot` must be writable `usize` slots.
#[allow(unsafe_code, clippy::too_many_arguments)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ctai_wasm_multi_seal(
    suite_id: u16,
    policy_preset: u32,
    min_epoch: u32,
    req_sig: u8,
    recip_eks_packed_ptr: *const u8,
    recip_eks_packed_len: usize,
    mode: u32,
    sender_seed_ptr: *const u8,
    sender_epoch: u32,
    pt_ptr: *const u8,
    pt_len: usize,
    aad_ptr: *const u8,
    aad_len: usize,
    out_ptr_slot: *mut usize,
    out_len_slot: *mut usize,
) -> i32 {
    run_ffi(|| {
        prepare_out_slots(out_ptr_slot, out_len_slot)?;
        let policy = build_policy(policy_preset, min_epoch, req_sig)?;
        let recip_mode = parse_recipient_mode(mode)?;
        if recip_eks_packed_ptr.is_null() {
            return Err(CTAI_ERR_NULL_POINTER);
        }
        let packed = read_slice(recip_eks_packed_ptr, recip_eks_packed_len)?;
        let sender_seed = read_opt_seed_64(sender_seed_ptr)?;
        let pt = read_slice(pt_ptr, pt_len)?;
        let aad = read_slice(aad_ptr, aad_len)?;
        dispatch_suite!(
            suite_id,
            multi_seal_impl,
            &policy,
            packed,
            recip_mode,
            sender_seed,
            sender_epoch,
            pt,
            aad,
            out_ptr_slot,
            out_len_slot
        )
    })
}

/// Opens and authenticates a `0x02 MultiRecip` envelope.
///
/// # Safety
/// `recip_seed_ptr` must be readable for 64 bytes, other non-null input pointers must be valid for
/// their declared lengths, and `out_ptr_slot` / `out_len_slot` must be writable `usize` slots.
#[allow(unsafe_code, clippy::too_many_arguments)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ctai_wasm_multi_open(
    suite_id: u16,
    policy_preset: u32,
    min_epoch: u32,
    req_sig: u8,
    recip_seed_ptr: *const u8,
    recip_epoch: u32,
    exp_vk_ptr: *const u8,
    exp_vk_len: usize,
    env_ptr: *const u8,
    env_len: usize,
    aad_ptr: *const u8,
    aad_len: usize,
    out_ptr_slot: *mut usize,
    out_len_slot: *mut usize,
) -> i32 {
    run_ffi(|| {
        prepare_out_slots(out_ptr_slot, out_len_slot)?;
        let policy = build_policy(policy_preset, min_epoch, req_sig)?;
        let recip_seed = read_seed_64(recip_seed_ptr)?;
        let exp_vk = read_opt_slice(exp_vk_ptr, exp_vk_len)?;
        let env = read_slice(env_ptr, env_len)?;
        let aad = read_slice(aad_ptr, aad_len)?;
        dispatch_suite!(
            suite_id,
            multi_open_impl,
            &policy,
            recip_seed,
            recip_epoch,
            exp_vk,
            env,
            aad,
            out_ptr_slot,
            out_len_slot
        )
    })
}

/// Creates a `0x03 Signed` attached (`detached == 0`) or detached (`detached != 0`) envelope.
///
/// # Safety
/// `sender_seed_ptr` must be readable for 64 bytes, other non-null input pointers must be valid for
/// their declared lengths, and `out_ptr_slot` / `out_len_slot` must be writable `usize` slots.
#[allow(unsafe_code, clippy::too_many_arguments)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ctai_wasm_sign(
    suite_id: u16,
    policy_preset: u32,
    min_epoch: u32,
    sender_seed_ptr: *const u8,
    sender_epoch: u32,
    msg_ptr: *const u8,
    msg_len: usize,
    aad_ptr: *const u8,
    aad_len: usize,
    detached: u8,
    out_ptr_slot: *mut usize,
    out_len_slot: *mut usize,
) -> i32 {
    run_ffi(|| {
        prepare_out_slots(out_ptr_slot, out_len_slot)?;
        let policy = build_policy(policy_preset, min_epoch, 0)?;
        let sender_seed = read_seed_64(sender_seed_ptr)?;
        let msg = read_slice(msg_ptr, msg_len)?;
        let aad = read_slice(aad_ptr, aad_len)?;
        dispatch_suite!(
            suite_id,
            sign_impl,
            &policy,
            sender_seed,
            sender_epoch,
            msg,
            aad,
            detached != 0,
            out_ptr_slot,
            out_len_slot
        )
    })
}

/// Verifies a `0x03 Signed` envelope (`has_detached_msg == 0` for attached, `!= 0` for detached).
///
/// # Safety
/// Non-null input pointers must be valid for their declared byte lengths, and `out_ptr_slot` /
/// `out_len_slot` must both be either null or writable `usize` slots.
#[allow(unsafe_code, clippy::too_many_arguments)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ctai_wasm_verify(
    suite_id: u16,
    policy_preset: u32,
    min_epoch: u32,
    sender_vk_ptr: *const u8,
    sender_vk_len: usize,
    env_ptr: *const u8,
    env_len: usize,
    detached_msg_ptr: *const u8,
    detached_msg_len: usize,
    has_detached_msg: u8,
    aad_ptr: *const u8,
    aad_len: usize,
    out_ptr_slot: *mut usize,
    out_len_slot: *mut usize,
) -> i32 {
    run_ffi(|| {
        prepare_opt_out_slots(out_ptr_slot, out_len_slot)?;
        let policy = build_policy(policy_preset, min_epoch, 0)?;
        if sender_vk_ptr.is_null() {
            return Err(CTAI_ERR_NULL_POINTER);
        }
        let sender_vk = read_slice(sender_vk_ptr, sender_vk_len)?;
        let env = read_slice(env_ptr, env_len)?;
        let detached_msg = if has_detached_msg != 0 {
            Some(read_slice(detached_msg_ptr, detached_msg_len)?)
        } else {
            if detached_msg_len > 0 {
                return Err(CTAI_ERR_INVALID_ARGUMENT);
            }
            None
        };
        let aad = read_slice(aad_ptr, aad_len)?;
        dispatch_suite!(
            suite_id,
            verify_impl,
            &policy,
            sender_vk,
            env,
            detached_msg,
            aad,
            out_ptr_slot,
            out_len_slot
        )
    })
}

/// Initializes a stateful `0x04 StreamChunk` sealer handle (`>= 1` on success, `0` on failure).
/// Writes status (`0` or negative error code) to `out_status` if non-null.
///
/// # Safety
/// Non-null input pointers must be valid for their declared byte lengths, and non-null `out_status`
/// must be writable for `i32`.
#[allow(unsafe_code, clippy::too_many_arguments)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ctai_wasm_stream_sealer_new(
    suite_id: u16,
    policy_preset: u32,
    min_epoch: u32,
    req_sig: u8,
    recip_ek_ptr: *const u8,
    recip_ek_len: usize,
    aad_ptr: *const u8,
    aad_len: usize,
    out_status: *mut i32,
) -> u32 {
    let res = catch_unwind(AssertUnwindSafe(|| -> Result<u32, i32> {
        let policy = build_policy(policy_preset, min_epoch, req_sig)?;
        if policy.require_sender_signature {
            return Err(CTAI_ERR_POLICY_VIOLATION);
        }
        if recip_ek_ptr.is_null() {
            return Err(CTAI_ERR_NULL_POINTER);
        }
        let recip_ek = read_slice(recip_ek_ptr, recip_ek_len)?;
        let aad = read_slice(aad_ptr, aad_len)?;
        let sealer = dispatch_suite!(suite_id, stream_sealer_new_impl, &policy, recip_ek, aad)?;
        insert_sealer(sealer)
    }));

    let (handle, status) = match res {
        Ok(Ok(h)) => (h, CTAI_OK),
        Ok(Err(code)) => (0, code),
        Err(_) => (0, CTAI_ERR_INTERNAL_PANIC),
    };
    if !out_status.is_null() {
        let _ = write_slot(out_status, status);
    }
    handle
}

/// Seals the next sequential chunk on an active `StreamSealer` handle.
///
/// # Safety
/// Non-null `pt_ptr` must be readable for `pt_len` bytes, and `out_ptr_slot` / `out_len_slot`
/// must be writable `usize` output slots.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ctai_wasm_stream_sealer_seal_chunk(
    handle: u32,
    pt_ptr: *const u8,
    pt_len: usize,
    is_final: u8,
    out_ptr_slot: *mut usize,
    out_len_slot: *mut usize,
) -> i32 {
    run_ffi(|| {
        prepare_out_slots(out_ptr_slot, out_len_slot)?;
        let pt = read_slice(pt_ptr, pt_len)?;
        let chunk = with_sealer_mut(handle, |sealer| {
            sealer.seal_chunk(pt, is_final != 0).map_err(error_to_code)
        })??;
        write_out_vec(chunk, out_ptr_slot, out_len_slot)
    })
}

/// Seals the next sequential chunk directly into a caller-provided buffer with zero heap allocations.
///
/// If `out_cap` is smaller than required, writes the exact required byte length to `*out_len_slot`,
/// leaves stream state unchanged, and returns [`CTAI_ERR_BUFFER_TOO_SMALL`].
///
/// # Safety
/// Non-null `pt_ptr` and `out_ptr` must be valid, disjoint memory ranges for their declared lengths,
/// and `out_len_slot` must be a disjoint writable `usize` slot.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ctai_wasm_stream_sealer_seal_chunk_into(
    handle: u32,
    pt_ptr: *const u8,
    pt_len: usize,
    is_final: u8,
    out_ptr: *mut u8,
    out_cap: usize,
    out_len_slot: *mut usize,
) -> i32 {
    run_ffi(|| {
        if out_len_slot.is_null() {
            return Err(CTAI_ERR_NULL_POINTER);
        }
        check_into_disjoint(pt_ptr, pt_len, out_ptr, out_cap, out_len_slot)?;
        clear_opt_slot(out_len_slot);
        let pt = read_slice(pt_ptr, pt_len)?;
        let out = read_mut_slice(out_ptr, out_cap)?;
        match with_sealer_mut(handle, |sealer| {
            sealer.seal_chunk_into(pt, is_final != 0, out)
        })? {
            Ok(written) => write_slot(out_len_slot, written),
            Err((code, required)) => {
                let _ = write_slot(out_len_slot, required);
                Err(code)
            }
        }
    })
}

/// Zeroizes and frees an active `StreamSealer` handle. Safe no-op on `0` or already-freed handles.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub extern "C" fn ctai_wasm_stream_sealer_free(handle: u32) {
    let _ = catch_unwind(AssertUnwindSafe(|| free_sealer(handle)));
}

/// Initializes a stateful `0x04 StreamChunk` opener handle (`>= 1` on success, `0` on failure).
/// Writes status (`0` or negative error code) to `out_status` if non-null.
///
/// # Safety
/// `recip_seed_ptr` must be readable for 64 bytes, non-null `aad_ptr` must be readable for
/// `aad_len` bytes, and non-null `out_status` must be writable for `i32`.
#[allow(unsafe_code, clippy::too_many_arguments)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ctai_wasm_stream_opener_new(
    suite_id: u16,
    policy_preset: u32,
    min_epoch: u32,
    req_sig: u8,
    recip_seed_ptr: *const u8,
    recip_epoch: u32,
    aad_ptr: *const u8,
    aad_len: usize,
    out_status: *mut i32,
) -> u32 {
    let res = catch_unwind(AssertUnwindSafe(|| -> Result<u32, i32> {
        let policy = build_policy(policy_preset, min_epoch, req_sig)?;
        if policy.require_sender_signature {
            return Err(CTAI_ERR_POLICY_VIOLATION);
        }
        let recip_seed = read_seed_64(recip_seed_ptr)?;
        let aad = read_slice(aad_ptr, aad_len)?;
        let opener = dispatch_suite!(
            suite_id,
            stream_opener_new_impl,
            &policy,
            recip_seed,
            recip_epoch,
            aad
        )?;
        insert_opener(opener)
    }));

    let (handle, status) = match res {
        Ok(Ok(h)) => (h, CTAI_OK),
        Ok(Err(code)) => (0, code),
        Err(_) => (0, CTAI_ERR_INTERNAL_PANIC),
    };
    if !out_status.is_null() {
        let _ = write_slot(out_status, status);
    }
    handle
}

/// Opens and authenticates the next sequential chunk on an active `StreamOpener` handle.
///
/// # Safety
/// Non-null `chunk_ptr` must be readable for `chunk_len` bytes, and `out_ptr_slot` /
/// `out_len_slot` must be writable `usize` output slots.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ctai_wasm_stream_opener_open_chunk(
    handle: u32,
    chunk_ptr: *const u8,
    chunk_len: usize,
    out_ptr_slot: *mut usize,
    out_len_slot: *mut usize,
) -> i32 {
    run_ffi(|| {
        prepare_out_slots(out_ptr_slot, out_len_slot)?;
        let chunk = read_slice(chunk_ptr, chunk_len)?;
        let pt = with_opener_mut(handle, |opener| {
            opener.open_chunk(chunk).map_err(error_to_code)
        })??;
        write_out_zeroizing(pt, out_ptr_slot, out_len_slot)
    })
}

/// Authenticates and decrypts the next sequential chunk directly into a caller-provided buffer.
///
/// If `out_cap` is smaller than required, writes the exact required plaintext length to
/// `*out_len_slot`, leaves stream state unchanged, and returns [`CTAI_ERR_BUFFER_TOO_SMALL`].
///
/// # Safety
/// Non-null `chunk_ptr` and `out_ptr` must be valid, disjoint memory ranges for their declared
/// lengths, and `out_len_slot` must be a disjoint writable `usize` slot.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ctai_wasm_stream_opener_open_chunk_into(
    handle: u32,
    chunk_ptr: *const u8,
    chunk_len: usize,
    out_ptr: *mut u8,
    out_cap: usize,
    out_len_slot: *mut usize,
) -> i32 {
    run_ffi(|| {
        if out_len_slot.is_null() {
            return Err(CTAI_ERR_NULL_POINTER);
        }
        check_into_disjoint(chunk_ptr, chunk_len, out_ptr, out_cap, out_len_slot)?;
        clear_opt_slot(out_len_slot);
        let chunk = read_slice(chunk_ptr, chunk_len)?;
        let out = read_mut_slice(out_ptr, out_cap)?;
        match with_opener_mut(handle, |opener| opener.open_chunk_into(chunk, out))? {
            Ok(written) => write_slot(out_len_slot, written),
            Err((code, required)) => {
                let _ = write_slot(out_len_slot, required);
                Err(code)
            }
        }
    })
}

/// Finalizes a `StreamOpener` handle, verifying the terminal `is_final = 1` chunk was authenticated.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub extern "C" fn ctai_wasm_stream_opener_finish(handle: u32) -> i32 {
    run_ffi(|| with_opener_mut(handle, |opener| opener.finish().map_err(error_to_code))?)
}

/// Zeroizes and frees an active `StreamOpener` handle (including its bound private key).
/// Safe no-op on `0` or already-freed handles.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub extern "C" fn ctai_wasm_stream_opener_free(handle: u32) {
    let _ = catch_unwind(AssertUnwindSafe(|| free_opener(handle)));
}

/// Expands a 64-byte KEM private seed once into a cached handle written to `*out_handle_slot`.
///
/// # Safety
/// `sk_seed_ptr` must be readable for 64 bytes and `out_handle_slot` must be a writable `u32` slot.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ctai_wasm_kem_key_expand(
    suite_id: u16,
    sk_seed_ptr: *const u8,
    epoch: u32,
    out_handle_slot: *mut u32,
) -> i32 {
    run_ffi(|| {
        clear_opt_slot(out_handle_slot);
        if out_handle_slot.is_null() {
            return Err(CTAI_ERR_NULL_POINTER);
        }
        let seed = read_seed_64(sk_seed_ptr)?;
        let state = ExpandedKemState::new(suite_id, &seed, epoch, false)?;
        let handle = insert_kem_key(state)?;
        write_slot(out_handle_slot, handle)
    })
}

/// Expands a 64-byte KEM private seed into a cached handle with pre-expanded `FrodoKEM-1344`
/// public Matrix A (`3.45 MiB` for `0x0102`, `0x0112`, `0x0113`, `0x0114`; no-op cache flag on other suites).
///
/// # Safety
/// `sk_seed_ptr` must be readable for 64 bytes and `out_handle_slot` must be a writable `u32` slot.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ctai_wasm_kem_key_expand_cached_matrix_a(
    suite_id: u16,
    sk_seed_ptr: *const u8,
    epoch: u32,
    out_handle_slot: *mut u32,
) -> i32 {
    run_ffi(|| {
        clear_opt_slot(out_handle_slot);
        if out_handle_slot.is_null() {
            return Err(CTAI_ERR_NULL_POINTER);
        }
        let seed = read_seed_64(sk_seed_ptr)?;
        let state = ExpandedKemState::new(suite_id, &seed, epoch, true)?;
        let handle = insert_kem_key(state)?;
        write_slot(out_handle_slot, handle)
    })
}

/// Zeroizes and frees an expanded KEM key handle. Safe no-op on `0` or already-freed handles.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub extern "C" fn ctai_wasm_kem_key_free(handle: u32) {
    let _ = catch_unwind(AssertUnwindSafe(|| free_kem_key(handle)));
}

/// Expands a 64-byte signing private seed once into a cached prepared signing key handle.
///
/// # Safety
/// `sk_seed_ptr` must be readable for 64 bytes and `out_handle_slot` must be a writable `u32` slot.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ctai_wasm_sig_key_prepare(
    suite_id: u16,
    sk_seed_ptr: *const u8,
    epoch: u32,
    out_handle_slot: *mut u32,
) -> i32 {
    run_ffi(|| {
        clear_opt_slot(out_handle_slot);
        if out_handle_slot.is_null() {
            return Err(CTAI_ERR_NULL_POINTER);
        }
        let seed = read_seed_64(sk_seed_ptr)?;
        let state = PreparedSigState::new(suite_id, &seed, epoch)?;
        let handle = insert_sig_key(state)?;
        write_slot(out_handle_slot, handle)
    })
}

/// Zeroizes and frees a prepared signing key handle. Safe no-op on `0` or already-freed handles.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub extern "C" fn ctai_wasm_sig_key_free(handle: u32) {
    let _ = catch_unwind(AssertUnwindSafe(|| free_sig_key(handle)));
}

/// Opens and authenticates a `0x01 SingleRecip` envelope using a cached expanded KEM key handle.
///
/// # Safety
/// Non-null input pointers must be valid for their declared byte lengths, and `out_ptr_slot` /
/// `out_len_slot` must be writable `usize` slots.
#[allow(unsafe_code, clippy::too_many_arguments)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ctai_wasm_open_expanded(
    key_handle: u32,
    policy_preset: u32,
    min_epoch: u32,
    req_sig: u8,
    exp_vk_ptr: *const u8,
    exp_vk_len: usize,
    env_ptr: *const u8,
    env_len: usize,
    aad_ptr: *const u8,
    aad_len: usize,
    out_ptr_slot: *mut usize,
    out_len_slot: *mut usize,
) -> i32 {
    run_ffi(|| {
        prepare_out_slots(out_ptr_slot, out_len_slot)?;
        let policy = build_policy(policy_preset, min_epoch, req_sig)?;
        let key = get_kem_key(key_handle)?;
        let exp_vk = read_opt_slice(exp_vk_ptr, exp_vk_len)?;
        let env = read_slice(env_ptr, env_len)?;
        let aad = read_slice(aad_ptr, aad_len)?;
        let pt = open_expanded_state(&key, &policy, exp_vk, env, aad)?;
        write_out_zeroizing(pt, out_ptr_slot, out_len_slot)
    })
}

/// Opens and authenticates a `0x02 MultiRecip` envelope using a cached expanded KEM key handle.
///
/// # Safety
/// Non-null input pointers must be valid for their declared byte lengths, and `out_ptr_slot` /
/// `out_len_slot` must be writable `usize` slots.
#[allow(unsafe_code, clippy::too_many_arguments)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ctai_wasm_multi_open_expanded(
    key_handle: u32,
    policy_preset: u32,
    min_epoch: u32,
    req_sig: u8,
    exp_vk_ptr: *const u8,
    exp_vk_len: usize,
    env_ptr: *const u8,
    env_len: usize,
    aad_ptr: *const u8,
    aad_len: usize,
    out_ptr_slot: *mut usize,
    out_len_slot: *mut usize,
) -> i32 {
    run_ffi(|| {
        prepare_out_slots(out_ptr_slot, out_len_slot)?;
        let policy = build_policy(policy_preset, min_epoch, req_sig)?;
        let key = get_kem_key(key_handle)?;
        let exp_vk = read_opt_slice(exp_vk_ptr, exp_vk_len)?;
        let env = read_slice(env_ptr, env_len)?;
        let aad = read_slice(aad_ptr, aad_len)?;
        let pt = multi_open_expanded_state(&key, &policy, exp_vk, env, aad)?;
        write_out_zeroizing(pt, out_ptr_slot, out_len_slot)
    })
}

/// Initializes a stateful `0x04 StreamChunk` opener handle backed by a cached expanded KEM key.
///
/// Retains a strong internal reference to the expanded key so `key_handle` may safely be freed
/// while the returned stream opener remains active.
///
/// # Safety
/// Non-null `aad_ptr` must be readable for `aad_len` bytes, and `out_handle_slot` must be a
/// writable `u32` slot.
#[allow(unsafe_code, clippy::too_many_arguments)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ctai_wasm_stream_opener_new_expanded(
    key_handle: u32,
    policy_preset: u32,
    min_epoch: u32,
    req_sig: u8,
    aad_ptr: *const u8,
    aad_len: usize,
    out_handle_slot: *mut u32,
) -> i32 {
    run_ffi(|| {
        clear_opt_slot(out_handle_slot);
        if out_handle_slot.is_null() {
            return Err(CTAI_ERR_NULL_POINTER);
        }
        let policy = build_policy(policy_preset, min_epoch, req_sig)?;
        if policy.require_sender_signature {
            return Err(CTAI_ERR_POLICY_VIOLATION);
        }
        let key = get_kem_key(key_handle)?;
        let aad = read_slice(aad_ptr, aad_len)?;
        let opener = stream_opener_new_expanded_state(key, &policy, aad)?;
        let handle = insert_opener(opener)?;
        write_slot(out_handle_slot, handle)
    })
}

/// Seals a signed (`StE`) `0x01 SingleRecip` envelope using a cached prepared signing key handle.
///
/// # Safety
/// Non-null input pointers must be valid for their declared byte lengths, and `out_ptr_slot` /
/// `out_len_slot` must be writable `usize` slots.
#[allow(unsafe_code, clippy::too_many_arguments)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ctai_wasm_seal_prepared(
    sig_key_handle: u32,
    policy_preset: u32,
    min_epoch: u32,
    req_sig: u8,
    recip_ek_ptr: *const u8,
    recip_ek_len: usize,
    pt_ptr: *const u8,
    pt_len: usize,
    aad_ptr: *const u8,
    aad_len: usize,
    out_ptr_slot: *mut usize,
    out_len_slot: *mut usize,
) -> i32 {
    run_ffi(|| {
        prepare_out_slots(out_ptr_slot, out_len_slot)?;
        let policy = build_policy(policy_preset, min_epoch, req_sig)?;
        if recip_ek_ptr.is_null() {
            return Err(CTAI_ERR_NULL_POINTER);
        }
        let recip_ek = read_slice(recip_ek_ptr, recip_ek_len)?;
        let pt = read_slice(pt_ptr, pt_len)?;
        let aad = read_slice(aad_ptr, aad_len)?;
        let env = with_sig_key(sig_key_handle, |sig_key| {
            seal_prepared_state(sig_key, &policy, recip_ek, pt, aad)
        })??;
        write_out_vec(env, out_ptr_slot, out_len_slot)
    })
}

/// Seals a signed (`StE`) `0x02 MultiRecip` envelope using a cached prepared signing key handle
/// and length-prefixed packed recipient EKs (`[u32le(count), (u32le(len_i) || ek_i)...]`).
///
/// # Safety
/// Non-null input pointers must be valid for their declared byte lengths, and `out_ptr_slot` /
/// `out_len_slot` must be writable `usize` slots.
#[allow(unsafe_code, clippy::too_many_arguments)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ctai_wasm_multi_seal_prepared(
    sig_key_handle: u32,
    policy_preset: u32,
    min_epoch: u32,
    req_sig: u8,
    recip_eks_packed_ptr: *const u8,
    recip_eks_packed_len: usize,
    mode: u32,
    pt_ptr: *const u8,
    pt_len: usize,
    aad_ptr: *const u8,
    aad_len: usize,
    out_ptr_slot: *mut usize,
    out_len_slot: *mut usize,
) -> i32 {
    run_ffi(|| {
        prepare_out_slots(out_ptr_slot, out_len_slot)?;
        let policy = build_policy(policy_preset, min_epoch, req_sig)?;
        let recip_mode = parse_recipient_mode(mode)?;
        if recip_eks_packed_ptr.is_null() {
            return Err(CTAI_ERR_NULL_POINTER);
        }
        let packed = read_slice(recip_eks_packed_ptr, recip_eks_packed_len)?;
        let pt = read_slice(pt_ptr, pt_len)?;
        let aad = read_slice(aad_ptr, aad_len)?;
        let env = with_sig_key(sig_key_handle, |sig_key| {
            multi_seal_prepared_state(sig_key, &policy, packed, recip_mode, pt, aad)
        })??;
        write_out_vec(env, out_ptr_slot, out_len_slot)
    })
}

/// Creates a `0x03 Signed` attached (`detached == 0`) or detached (`detached != 0`) envelope
/// using a cached prepared signing key handle.
///
/// # Safety
/// Non-null input pointers must be valid for their declared byte lengths, and `out_ptr_slot` /
/// `out_len_slot` must be writable `usize` slots.
#[allow(unsafe_code, clippy::too_many_arguments)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ctai_wasm_sign_prepared(
    sig_key_handle: u32,
    policy_preset: u32,
    min_epoch: u32,
    req_sig: u8,
    msg_ptr: *const u8,
    msg_len: usize,
    aad_ptr: *const u8,
    aad_len: usize,
    detached: u8,
    out_ptr_slot: *mut usize,
    out_len_slot: *mut usize,
) -> i32 {
    run_ffi(|| {
        prepare_out_slots(out_ptr_slot, out_len_slot)?;
        let policy = build_policy(policy_preset, min_epoch, req_sig)?;
        let msg = read_slice(msg_ptr, msg_len)?;
        let aad = read_slice(aad_ptr, aad_len)?;
        let env = with_sig_key(sig_key_handle, |sig_key| {
            sign_prepared_state(sig_key, &policy, msg, aad, detached != 0)
        })??;
        write_out_vec(env, out_ptr_slot, out_len_slot)
    })
}

/// Inspects unauthenticated cleartext metadata from a `CTAI-PQ-ENV v1` header prefix.
///
/// # Safety
/// Non-null `env_ptr` must be readable for `env_len` bytes, and `out_suite_u16`, `out_type_u8`,
/// `out_flags_u16`, and `out_epoch_u32` must be writable output pointers.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ctai_wasm_inspect_header(
    env_ptr: *const u8,
    env_len: usize,
    out_suite_u16: *mut u16,
    out_type_u8: *mut u8,
    out_flags_u16: *mut u16,
    out_epoch_u32: *mut u32,
) -> i32 {
    run_ffi(|| {
        check_distinct_out_ranges(&[
            opt_out_range(out_suite_u16, 1),
            opt_out_range(out_type_u8, 1),
            opt_out_range(out_flags_u16, 1),
            opt_out_range(out_epoch_u32, 1),
        ])?;
        clear_opt_slot(out_suite_u16);
        clear_opt_slot(out_type_u8);
        clear_opt_slot(out_flags_u16);
        clear_opt_slot(out_epoch_u32);
        if out_suite_u16.is_null()
            || out_type_u8.is_null()
            || out_flags_u16.is_null()
            || out_epoch_u32.is_null()
        {
            return Err(CTAI_ERR_NULL_POINTER);
        }
        let env = read_slice(env_ptr, env_len)?;
        let (suite, env_type, flags, epoch) = inspect_header_impl(env).map_err(error_to_code)?;
        write_slot(out_suite_u16, suite)?;
        write_slot(out_type_u8, env_type)?;
        write_slot(out_flags_u16, flags)?;
        write_slot(out_epoch_u32, epoch)?;
        Ok(())
    })
}

// ---------------------------------------------------------------------------
// Exported WASM C-ABI Entry Points: 0x05 SessionChannel
// ---------------------------------------------------------------------------

/// Initiates Flight 1 of a 2-flight 1-RTT `0x05 SessionChannel` handshake to `responder_ek`.
///
/// Writes a `SessionPending` handle to `*out_pending_handle_ptr` and the serialized
/// `FLAG_SESSION_HANDSHAKE` ClientHello wire bytes to `(*out_hello_ptr_ptr, *out_hello_len_ptr)`.
///
/// # Safety
/// Non-null input pointers must be readable for their declared lengths, and all three output
/// pointer slots must be writable.
#[allow(unsafe_code, clippy::too_many_arguments)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ctai_wasm_session_initiate(
    suite_id: u16,
    preset: u32,
    min_epoch: u32,
    req_sig: u8,
    responder_ek_ptr: *const u8,
    responder_ek_len: usize,
    aad_ptr: *const u8,
    aad_len: usize,
    out_pending_handle_ptr: *mut u32,
    out_hello_ptr_ptr: *mut usize,
    out_hello_len_ptr: *mut usize,
) -> i32 {
    run_ffi(|| {
        check_distinct_out_ranges(&[
            opt_out_range(out_pending_handle_ptr, 1),
            opt_out_range(out_hello_ptr_ptr, 1),
            opt_out_range(out_hello_len_ptr, 1),
        ])?;
        clear_opt_slot(out_pending_handle_ptr);
        clear_out_slots(out_hello_ptr_ptr, out_hello_len_ptr);
        if out_pending_handle_ptr.is_null() {
            return Err(CTAI_ERR_NULL_POINTER);
        }
        require_out_slots(out_hello_ptr_ptr, out_hello_len_ptr)?;
        let policy = build_policy(preset, min_epoch, req_sig)?;
        if policy.require_sender_signature {
            return Err(CTAI_ERR_POLICY_VIOLATION);
        }
        if responder_ek_ptr.is_null() {
            return Err(CTAI_ERR_NULL_POINTER);
        }
        let responder_ek = read_slice(responder_ek_ptr, responder_ek_len)?;
        let aad = read_slice(aad_ptr, aad_len)?;
        let (pending, hello) = session_initiate_state(suite_id, &policy, responder_ek, aad)?;
        let pending_handle = insert_session_pending(Box::new(pending))?;
        if let Err(code) = write_out_vec(hello, out_hello_ptr_ptr, out_hello_len_ptr) {
            free_session_pending(pending_handle);
            clear_opt_slot(out_pending_handle_ptr);
            return Err(code);
        }
        if let Err(code) = write_slot(out_pending_handle_ptr, pending_handle) {
            free_session_pending(pending_handle);
            clear_opt_slot(out_pending_handle_ptr);
            return Err(code);
        }
        Ok(())
    })
}

/// Accepts Flight 1 (`client_hello`) of a 2-flight 1-RTT `0x05 SessionChannel` handshake using
/// a cached expanded KEM key handle (`responder_dk_handle`).
///
/// Writes the active responder `SessionChannel` handle to `*out_channel_handle_ptr` and the
/// 88-byte `FLAG_SESSION_HANDSHAKE_ACK` ServerHello wire bytes to
/// `(*out_hello_ptr_ptr, *out_hello_len_ptr)`.
///
/// # Safety
/// Non-null input pointers must be readable for their declared lengths, and all three output
/// pointer slots must be writable.
#[allow(unsafe_code, clippy::too_many_arguments)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ctai_wasm_session_accept_expanded(
    suite_id: u16,
    preset: u32,
    min_epoch: u32,
    req_sig: u8,
    responder_dk_handle: u32,
    client_hello_ptr: *const u8,
    client_hello_len: usize,
    aad_ptr: *const u8,
    aad_len: usize,
    out_channel_handle_ptr: *mut u32,
    out_hello_ptr_ptr: *mut usize,
    out_hello_len_ptr: *mut usize,
) -> i32 {
    run_ffi(|| {
        check_distinct_out_ranges(&[
            opt_out_range(out_channel_handle_ptr, 1),
            opt_out_range(out_hello_ptr_ptr, 1),
            opt_out_range(out_hello_len_ptr, 1),
        ])?;
        clear_opt_slot(out_channel_handle_ptr);
        clear_out_slots(out_hello_ptr_ptr, out_hello_len_ptr);
        if out_channel_handle_ptr.is_null() {
            return Err(CTAI_ERR_NULL_POINTER);
        }
        require_out_slots(out_hello_ptr_ptr, out_hello_len_ptr)?;
        let policy = build_policy(preset, min_epoch, req_sig)?;
        if policy.require_sender_signature {
            return Err(CTAI_ERR_POLICY_VIOLATION);
        }
        let key = get_kem_key(responder_dk_handle)?;
        let client_hello = read_slice(client_hello_ptr, client_hello_len)?;
        let aad = read_slice(aad_ptr, aad_len)?;
        let (channel, server_hello) =
            session_accept_expanded_state(suite_id, &key, client_hello, aad, &policy)?;
        let ch_handle = insert_session_channel(Box::new(channel))?;
        if let Err(code) = write_out_vec(server_hello, out_hello_ptr_ptr, out_hello_len_ptr) {
            free_session_channel(ch_handle);
            clear_opt_slot(out_channel_handle_ptr);
            return Err(code);
        }
        if let Err(code) = write_slot(out_channel_handle_ptr, ch_handle) {
            free_session_channel(ch_handle);
            clear_opt_slot(out_channel_handle_ptr);
            return Err(code);
        }
        Ok(())
    })
}

/// Completes the 2-flight 1-RTT `0x05 SessionChannel` handshake on the initiator by verifying the
/// responder's 88-byte `FLAG_SESSION_HANDSHAKE_ACK` ServerHello.
///
/// Consumes and frees `pending_handle` cleanly on [`CTAI_OK`]; leaves `pending_handle` intact on
/// pre-validation/argument errors until explicitly freed with [`ctai_wasm_session_pending_free`].
///
/// # Safety
/// Non-null `server_hello_ptr` must be readable for `server_hello_len` bytes, and
/// `out_channel_handle_ptr` must be a writable `u32` slot.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ctai_wasm_session_finish_initiator(
    pending_handle: u32,
    server_hello_ptr: *const u8,
    server_hello_len: usize,
    out_channel_handle_ptr: *mut u32,
) -> i32 {
    run_ffi(|| {
        clear_opt_slot(out_channel_handle_ptr);
        if out_channel_handle_ptr.is_null() {
            return Err(CTAI_ERR_NULL_POINTER);
        }
        let server_hello = read_slice(server_hello_ptr, server_hello_len)?;
        let pending = take_session_pending_if_prechecked(pending_handle, server_hello)?;
        let channel = pending.finish(server_hello)?;
        let ch_handle = insert_session_channel(Box::new(channel))?;
        if let Err(code) = write_slot(out_channel_handle_ptr, ch_handle) {
            free_session_channel(ch_handle);
            clear_opt_slot(out_channel_handle_ptr);
            return Err(code);
        }
        Ok(())
    })
}

/// Configures the symmetric `Key Phase` rotation frame threshold (`64..=2^20`) on an active
/// `0x05 SessionChannel`. Leaves the channel intact on invalid `limit`.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub extern "C" fn ctai_wasm_session_set_key_phase_limit(channel_handle: u32, limit: u64) -> i32 {
    run_ffi(|| with_session_channel_mut(channel_handle, |ch| ch.set_key_phase_limit(limit))?)
}

/// Writes the exact wire length produced when sealing `pt_len` plaintext bytes on `channel_handle`.
///
/// # Safety
/// `out_wire_len_ptr` must be a writable `u32` slot.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ctai_wasm_session_frame_wire_len(
    channel_handle: u32,
    pt_len: u32,
    out_wire_len_ptr: *mut u32,
) -> i32 {
    run_ffi(|| {
        clear_opt_slot(out_wire_len_ptr);
        if out_wire_len_ptr.is_null() {
            return Err(CTAI_ERR_NULL_POINTER);
        }
        let wire_len =
            with_session_channel_ref(channel_handle, |ch| ch.frame_wire_len(pt_len as usize))??;
        write_slot(out_wire_len_ptr, wire_len)
    })
}

/// Zero-allocation hot-path frame seal writing `header[40] || ct || tag` directly into `out_ptr`.
///
/// If `out_cap` is smaller than required, sets `*out_written_ptr = required`, leaves the session
/// state untouched, and returns [`CTAI_ERR_BUFFER_TOO_SMALL`].
///
/// # Safety
/// Non-null `pt_ptr` and `out_ptr` must be valid, disjoint memory ranges for their declared
/// lengths, and `out_written_ptr` must be a disjoint writable `usize` slot.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ctai_wasm_session_seal_frame_into(
    channel_handle: u32,
    pt_ptr: *const u8,
    pt_len: usize,
    out_ptr: *mut u8,
    out_cap: usize,
    out_written_ptr: *mut usize,
) -> i32 {
    run_ffi(|| {
        if out_written_ptr.is_null() {
            return Err(CTAI_ERR_NULL_POINTER);
        }
        check_into_disjoint(pt_ptr, pt_len, out_ptr, out_cap, out_written_ptr)?;
        clear_opt_slot(out_written_ptr);
        let pt = read_slice(pt_ptr, pt_len)?;
        let out = read_mut_slice(out_ptr, out_cap)?;
        match with_session_channel_mut(channel_handle, |ch| ch.seal_frame_into(pt, out))? {
            Ok(written) => write_slot(out_written_ptr, written),
            Err((code, required)) => {
                let _ = write_slot(out_written_ptr, required);
                Err(code)
            }
        }
    })
}

/// Zero-allocation hot-path frame open authenticating and decrypting `frame_ptr` into `out_ptr`.
///
/// If `out_cap` is smaller than required, sets `*out_written_ptr = pt_len`, leaves the `RFC 6479`
/// replay window and key-phase state untouched, and returns [`CTAI_ERR_BUFFER_TOO_SMALL`]. On
/// authentication failure, wipes `out_ptr[..pt_len]` and leaves the replay window untouched.
///
/// # Safety
/// Non-null `frame_ptr` and `out_ptr` must be valid, disjoint memory ranges for their declared
/// lengths, and `out_written_ptr` must be a disjoint writable `usize` slot.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ctai_wasm_session_open_frame_into(
    channel_handle: u32,
    frame_ptr: *const u8,
    frame_len: usize,
    out_ptr: *mut u8,
    out_cap: usize,
    out_written_ptr: *mut usize,
) -> i32 {
    run_ffi(|| {
        if out_written_ptr.is_null() {
            return Err(CTAI_ERR_NULL_POINTER);
        }
        check_into_disjoint(frame_ptr, frame_len, out_ptr, out_cap, out_written_ptr)?;
        clear_opt_slot(out_written_ptr);
        let frame = read_slice(frame_ptr, frame_len)?;
        let out = read_mut_slice(out_ptr, out_cap)?;
        match with_session_channel_mut(channel_handle, |ch| ch.open_frame_into(frame, out))? {
            Ok(written) => write_slot(out_written_ptr, written),
            Err((code, required)) => {
                let _ = write_slot(out_written_ptr, required);
                Err(code)
            }
        }
    })
}

/// Initiates an authenticated, non-blocking async Triple-Hedge PQ PCS rekey on an initiator
/// `0x05 SessionChannel`.
///
/// Writes a `SessionPendingRekey` handle to `*out_pending_rekey_handle_ptr` and the serialized
/// `FLAG_SESSION_REKEY` wire control frame to `(*out_wire_ptr_ptr, *out_wire_len_ptr)`.
///
/// # Safety
/// Non-null `peer_ek_ptr` must be readable for `peer_ek_len` bytes, and all three output pointer
/// slots must be writable.
#[allow(unsafe_code, clippy::too_many_arguments)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ctai_wasm_session_initiate_pq_rekey(
    channel_handle: u32,
    preset: u32,
    min_epoch: u32,
    req_sig: u8,
    peer_ek_ptr: *const u8,
    peer_ek_len: usize,
    out_pending_rekey_handle_ptr: *mut u32,
    out_wire_ptr_ptr: *mut usize,
    out_wire_len_ptr: *mut usize,
) -> i32 {
    run_ffi(|| {
        check_distinct_out_ranges(&[
            opt_out_range(out_pending_rekey_handle_ptr, 1),
            opt_out_range(out_wire_ptr_ptr, 1),
            opt_out_range(out_wire_len_ptr, 1),
        ])?;
        clear_opt_slot(out_pending_rekey_handle_ptr);
        clear_out_slots(out_wire_ptr_ptr, out_wire_len_ptr);
        if out_pending_rekey_handle_ptr.is_null() {
            return Err(CTAI_ERR_NULL_POINTER);
        }
        require_out_slots(out_wire_ptr_ptr, out_wire_len_ptr)?;
        let policy = build_policy(preset, min_epoch, req_sig)?;
        if policy.require_sender_signature {
            return Err(CTAI_ERR_POLICY_VIOLATION);
        }
        if peer_ek_ptr.is_null() {
            return Err(CTAI_ERR_NULL_POINTER);
        }
        let peer_ek = read_slice(peer_ek_ptr, peer_ek_len)?;
        let (pending_rekey, wire) =
            with_session_channel_mut(channel_handle, |ch| ch.initiate_pq_rekey(peer_ek, &policy))??;
        let rekey_handle = match insert_session_pending_rekey(Box::new(pending_rekey)) {
            Ok(h) => h,
            Err(code) => {
                let _ = with_session_channel_mut(channel_handle, |ch| ch.cancel_pending_pq_rekey());
                return Err(code);
            }
        };
        if let Err(code) = write_out_vec(wire, out_wire_ptr_ptr, out_wire_len_ptr) {
            free_session_pending_rekey(rekey_handle);
            let _ = with_session_channel_mut(channel_handle, |ch| ch.cancel_pending_pq_rekey());
            clear_opt_slot(out_pending_rekey_handle_ptr);
            return Err(code);
        }
        if let Err(code) = write_slot(out_pending_rekey_handle_ptr, rekey_handle) {
            free_session_pending_rekey(rekey_handle);
            let _ = with_session_channel_mut(channel_handle, |ch| ch.cancel_pending_pq_rekey());
            clear_opt_slot(out_pending_rekey_handle_ptr);
            return Err(code);
        }
        Ok(())
    })
}

/// Applies an authenticated `FLAG_SESSION_REKEY` PQ PCS control message on a responder
/// `0x05 SessionChannel` using a cached expanded KEM key handle (`own_dk_handle`).
///
/// # Safety
/// Non-null `rekey_wire_ptr` must be readable for `rekey_wire_len` bytes.
#[allow(unsafe_code, clippy::too_many_arguments)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ctai_wasm_session_apply_pq_rekey_expanded(
    channel_handle: u32,
    preset: u32,
    min_epoch: u32,
    req_sig: u8,
    own_dk_handle: u32,
    rekey_wire_ptr: *const u8,
    rekey_wire_len: usize,
) -> i32 {
    run_ffi(|| {
        let policy = build_policy(preset, min_epoch, req_sig)?;
        if policy.require_sender_signature {
            return Err(CTAI_ERR_POLICY_VIOLATION);
        }
        let own_dk = get_kem_key(own_dk_handle)?;
        let rekey_wire = read_slice(rekey_wire_ptr, rekey_wire_len)?;
        with_session_channel_mut(channel_handle, |ch| {
            ch.apply_pq_rekey_expanded(&own_dk, rekey_wire, &policy)
        })?
    })
}

/// Activates a previously prepared `SessionPendingRekey` handle on the session initiator.
///
/// Consumes and frees `pending_rekey_handle` cleanly on [`CTAI_OK`]; leaves mismatched handles
/// untouched on error.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub extern "C" fn ctai_wasm_session_activate_pq_rekey(
    channel_handle: u32,
    pending_rekey_handle: u32,
) -> i32 {
    run_ffi(|| {
        with_session_channel_mut(channel_handle, |ch| {
            if !ch.is_initiator {
                return Err(CTAI_ERR_STREAM_STATE_VIOLATION);
            }
            let state = ch.state.as_ref().ok_or(CTAI_ERR_STREAM_STATE_VIOLATION)?;
            let suite_id = state.suite_id();
            let sid = state.session_id();
            let next_epoch = state
                .pq_rekey_epoch()
                .checked_add(1)
                .ok_or(CTAI_ERR_STREAM_STATE_VIOLATION)?;
            let pending = take_session_pending_rekey_matching(
                pending_rekey_handle,
                suite_id,
                &sid,
                next_epoch,
            )?;
            ch.activate_pq_rekey(*pending)
        })?
    })
}

/// Cancels an unactivated local PQ PCS rekey on an initiator `0x05 SessionChannel`.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub extern "C" fn ctai_wasm_session_cancel_pending_pq_rekey(channel_handle: u32) -> i32 {
    run_ffi(|| with_session_channel_mut(channel_handle, |ch| ch.cancel_pending_pq_rekey())?)
}

/// Writes session metadata `(suite_id, pq_rekey_epoch, tx_phase_generation, rx_phase_generation)`.
///
/// # Safety
/// All four output pointers must be non-null and writable for their respective `u32`/`u64` types.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ctai_wasm_session_info(
    channel_handle: u32,
    out_suite_ptr: *mut u32,
    out_rekey_epoch_ptr: *mut u32,
    out_tx_gen_ptr: *mut u64,
    out_rx_gen_ptr: *mut u64,
) -> i32 {
    run_ffi(|| {
        check_distinct_out_ranges(&[
            opt_out_range(out_suite_ptr, 1),
            opt_out_range(out_rekey_epoch_ptr, 1),
            opt_out_range(out_tx_gen_ptr, 1),
            opt_out_range(out_rx_gen_ptr, 1),
        ])?;
        clear_opt_slot(out_suite_ptr);
        clear_opt_slot(out_rekey_epoch_ptr);
        clear_opt_slot(out_tx_gen_ptr);
        clear_opt_slot(out_rx_gen_ptr);
        if out_suite_ptr.is_null()
            || out_rekey_epoch_ptr.is_null()
            || out_tx_gen_ptr.is_null()
            || out_rx_gen_ptr.is_null()
        {
            return Err(CTAI_ERR_NULL_POINTER);
        }
        let (suite, rekey_epoch, tx_gen, rx_gen) =
            with_session_channel_ref(channel_handle, SessionChannelEntry::info)??;
        write_slot(out_suite_ptr, suite)?;
        write_slot(out_rekey_epoch_ptr, rekey_epoch)?;
        write_slot(out_tx_gen_ptr, tx_gen)?;
        write_slot(out_rx_gen_ptr, rx_gen)?;
        Ok(())
    })
}

/// Zeroizes and frees a `SessionPending` handle. Safe idempotent no-op on `0` or already-freed handles.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub extern "C" fn ctai_wasm_session_pending_free(handle: u32) -> i32 {
    run_ffi(|| {
        free_session_pending(handle);
        Ok(())
    })
}

/// Zeroizes and frees a `SessionChannel` handle. Safe idempotent no-op on `0` or already-freed handles.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub extern "C" fn ctai_wasm_session_channel_free(handle: u32) -> i32 {
    run_ffi(|| {
        free_session_channel(handle);
        Ok(())
    })
}

/// Zeroizes and frees a `SessionPendingRekey` handle. Safe idempotent no-op on `0` or already-freed handles.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub extern "C" fn ctai_wasm_session_pending_rekey_free(handle: u32) -> i32 {
    run_ffi(|| {
        free_session_pending_rekey(handle);
        Ok(())
    })
}

// ---------------------------------------------------------------------------
// Exported WASM C-ABI Entry Points: 0x07 MerkleBatchSigned
// ---------------------------------------------------------------------------

/// Signs `1..=65,536` messages (`<= 256 MiB` aggregate leaf bytes) in a single blinded RFC 9162
/// `0x07 MerkleBatchSigned` batch using a cached prepared signing key handle (`signer_key_handle`).
///
/// # Safety
/// `msg_ptrs_ptr` and `msg_lens_ptr` must each point to `msg_count` readable `usize` entries,
/// every non-zero-length message slice `(msg_ptrs[i], msg_lens[i])` and non-null `aad_ptr` must
/// be readable for its declared length, and `out_batch_handle_ptr` must be a writable `u32` slot.
#[allow(unsafe_code, clippy::too_many_arguments)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ctai_wasm_merkle_sign_batch_prepared(
    suite_id: u16,
    preset: u32,
    min_epoch: u32,
    req_sig: u8,
    signer_key_handle: u32,
    msg_ptrs_ptr: *const usize,
    msg_lens_ptr: *const usize,
    msg_count: usize,
    aad_ptr: *const u8,
    aad_len: usize,
    out_batch_handle_ptr: *mut u32,
) -> i32 {
    run_ffi(|| {
        clear_opt_slot(out_batch_handle_ptr);
        if out_batch_handle_ptr.is_null() {
            return Err(CTAI_ERR_NULL_POINTER);
        }
        let policy = build_policy(preset, min_epoch, req_sig)?;
        let msgs = read_merkle_messages(msg_ptrs_ptr, msg_lens_ptr, msg_count)?;
        let aad = read_slice(aad_ptr, aad_len)?;
        let batch = with_sig_key(signer_key_handle, |sig_key| {
            merkle_sign_prepared_state(suite_id, sig_key, &msgs, aad, &policy)
        })??;
        let handle = insert_merkle_batch(batch)?;
        if let Err(code) = write_slot(out_batch_handle_ptr, handle) {
            free_merkle_batch(handle);
            clear_opt_slot(out_batch_handle_ptr);
            return Err(code);
        }
        Ok(())
    })
}

/// Copies the canonical signed `0x07 MerkleBatchSigned` wire header from `batch_handle` into a
/// newly allocated WASM output buffer (`(*out_ptr_ptr, *out_len_ptr)`).
///
/// # Safety
/// `out_ptr_ptr` and `out_len_ptr` must be writable `usize` slots.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ctai_wasm_merkle_batch_header(
    batch_handle: u32,
    out_ptr_ptr: *mut usize,
    out_len_ptr: *mut usize,
) -> i32 {
    run_ffi(|| {
        prepare_out_slots(out_ptr_ptr, out_len_ptr)?;
        let batch = get_merkle_batch(batch_handle)?;
        write_out_vec(batch.header_wire().to_vec(), out_ptr_ptr, out_len_ptr)
    })
}

/// Writes the leaf count (`1..=65,536`) of `batch_handle` to `*out_count_ptr`.
///
/// # Safety
/// `out_count_ptr` must be a writable `u32` slot.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ctai_wasm_merkle_batch_leaf_count(
    batch_handle: u32,
    out_count_ptr: *mut u32,
) -> i32 {
    run_ffi(|| {
        clear_opt_slot(out_count_ptr);
        if out_count_ptr.is_null() {
            return Err(CTAI_ERR_NULL_POINTER);
        }
        let batch = get_merkle_batch(batch_handle)?;
        write_slot(out_count_ptr, batch.leaf_count())
    })
}

/// Extracts and serializes the compact blinded inclusion proof for `leaf_index` from `batch_handle`.
///
/// # Safety
/// `out_ptr_ptr` and `out_len_ptr` must be writable `usize` slots.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ctai_wasm_merkle_batch_extract_proof(
    batch_handle: u32,
    leaf_index: u32,
    out_ptr_ptr: *mut usize,
    out_len_ptr: *mut usize,
) -> i32 {
    run_ffi(|| {
        prepare_out_slots(out_ptr_ptr, out_len_ptr)?;
        let batch = get_merkle_batch(batch_handle)?;
        let proof_wire = batch.extract_proof_wire(leaf_index as usize)?;
        write_out_zeroizing(proof_wire, out_ptr_ptr, out_len_ptr)
    })
}

/// Authenticates a `0x07 MerkleBatchSigned` header ONCE against `sender_vk`, writing a reusable
/// `MerkleVerifiedRoot` handle to `*out_root_handle_ptr`.
///
/// # Safety
/// Non-null input pointers must be readable for their declared lengths, and `out_root_handle_ptr`
/// must be a writable `u32` slot.
#[allow(unsafe_code, clippy::too_many_arguments)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ctai_wasm_merkle_verify_header(
    suite_id: u16,
    preset: u32,
    min_epoch: u32,
    req_sig: u8,
    sender_vk_ptr: *const u8,
    sender_vk_len: usize,
    header_ptr: *const u8,
    header_len: usize,
    aad_ptr: *const u8,
    aad_len: usize,
    out_root_handle_ptr: *mut u32,
) -> i32 {
    run_ffi(|| {
        clear_opt_slot(out_root_handle_ptr);
        if out_root_handle_ptr.is_null() {
            return Err(CTAI_ERR_NULL_POINTER);
        }
        let policy = build_policy(preset, min_epoch, req_sig)?;
        if sender_vk_ptr.is_null() {
            return Err(CTAI_ERR_NULL_POINTER);
        }
        let sender_vk = read_slice(sender_vk_ptr, sender_vk_len)?;
        let header = read_slice(header_ptr, header_len)?;
        let aad = read_slice(aad_ptr, aad_len)?;
        let root = merkle_verify_header_state(suite_id, sender_vk, header, aad, &policy)?;
        let handle = insert_merkle_root(root)?;
        if let Err(code) = write_slot(out_root_handle_ptr, handle) {
            free_merkle_root(handle);
            clear_opt_slot(out_root_handle_ptr);
            return Err(code);
        }
        Ok(())
    })
}

/// Verifies a single item's blinded RFC 9162 inclusion proof against a verified `MerkleVerifiedRoot`
/// handle in `$O(\log_2 N)$` time without re-verifying the Dual-PQC signature.
///
/// # Safety
/// Non-null `msg_ptr` and `proof_ptr` must be readable for their declared lengths.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ctai_wasm_merkle_verify_item_proof(
    root_handle: u32,
    msg_ptr: *const u8,
    msg_len: usize,
    proof_ptr: *const u8,
    proof_len: usize,
) -> i32 {
    run_ffi(|| {
        let msg = read_slice(msg_ptr, msg_len)?;
        let proof_bytes = read_slice(proof_ptr, proof_len)?;
        let root = get_merkle_root(root_handle)?;
        let proof = MerkleInclusionProof::from_bytes(proof_bytes).map_err(error_to_code)?;
        root.verify_item_proof(msg, &proof)
    })
}

/// Zeroizes and frees a `MerkleBatch` handle. Safe idempotent no-op on `0` or already-freed handles.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub extern "C" fn ctai_wasm_merkle_batch_free(handle: u32) -> i32 {
    run_ffi(|| {
        free_merkle_batch(handle);
        Ok(())
    })
}

/// Frees a `MerkleVerifiedRoot` handle. Safe idempotent no-op on `0` or already-freed handles.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub extern "C" fn ctai_wasm_merkle_verified_root_free(handle: u32) -> i32 {
    run_ffi(|| {
        free_merkle_root(handle);
        Ok(())
    })
}

// ---------------------------------------------------------------------------
// M2 Misuse-Resistant Application Layer: Canonical Context, Authenticated
// Objects + Third-Party StE Receipts, Atomic Complete-Stream Opener &
// Fault-Hardened Signature Verification
// ---------------------------------------------------------------------------

fn read_u16_be_cursor(cursor: &mut &[u8]) -> Result<u16, i32> {
    if cursor.len() < 2 {
        return Err(CTAI_ERR_MALFORMED_HEADER);
    }
    let (head, tail) = cursor.split_at(2);
    *cursor = tail;
    let arr: [u8; 2] = head.try_into().map_err(|_| CTAI_ERR_MALFORMED_HEADER)?;
    Ok(u16::from_be_bytes(arr))
}

fn read_u32_be_cursor(cursor: &mut &[u8]) -> Result<u32, i32> {
    if cursor.len() < 4 {
        return Err(CTAI_ERR_MALFORMED_HEADER);
    }
    let (head, tail) = cursor.split_at(4);
    *cursor = tail;
    let arr: [u8; 4] = head.try_into().map_err(|_| CTAI_ERR_MALFORMED_HEADER)?;
    Ok(u32::from_be_bytes(arr))
}

fn read_exact_cursor<'a>(cursor: &mut &'a [u8], len: usize) -> Result<&'a [u8], i32> {
    if cursor.len() < len {
        return Err(CTAI_ERR_MALFORMED_HEADER);
    }
    let (head, tail) = cursor.split_at(len);
    *cursor = tail;
    Ok(head)
}

fn parse_unix_ts_bytes(bytes: &[u8]) -> Option<i64> {
    let is_ascii_decimal = match bytes.split_first() {
        Some((&b'-', rest)) => !rest.is_empty() && rest.iter().all(u8::is_ascii_digit),
        Some((first, rest)) if first.is_ascii_digit() => rest.iter().all(u8::is_ascii_digit),
        _ => false,
    };
    if is_ascii_decimal
        && let Ok(s) = core::str::from_utf8(bytes)
        && let Ok(ts) = s.parse::<i64>()
    {
        return Some(ts);
    }
    if let Ok(arr) = <[u8; 8]>::try_from(bytes) {
        return Some(i64::from_be_bytes(arr));
    }
    None
}

fn context_encode_canonical_impl(
    schema_kind: u32,
    schema_version: u32,
    entries_blob: &[u8],
) -> Result<Vec<u8>, i32> {
    if schema_version == 0 {
        return Err(CTAI_ERR_POLICY_VIOLATION);
    }
    let schema_ver_u16 = u16::try_from(schema_version).map_err(|_| CTAI_ERR_INVALID_ARGUMENT)?;
    let schema = match schema_kind {
        CTAI_CTX_SCHEMA_CUSTOM => RequiredContextSchema::new(schema_ver_u16, &[], false),
        CTAI_CTX_SCHEMA_STANDARD_OBJECT_V1 => {
            if schema_ver_u16 != 1 {
                return Err(CTAI_ERR_INVALID_ARGUMENT);
            }
            RequiredContextSchema::standard_object_v1()
        }
        CTAI_CTX_SCHEMA_STANDARD_RPC_V1 => {
            if schema_ver_u16 != 1 {
                return Err(CTAI_ERR_INVALID_ARGUMENT);
            }
            RequiredContextSchema::standard_rpc_v1()
        }
        _ => return Err(CTAI_ERR_INVALID_ARGUMENT),
    };

    let mut cursor = entries_blob;
    let count_u32 = read_u32_be_cursor(&mut cursor)?;
    if count_u32 == 0 {
        return Err(CTAI_ERR_POLICY_VIOLATION);
    }
    let count = usize::from(u16::try_from(count_u32).map_err(|_| CTAI_ERR_POLICY_VIOLATION)?);

    let mut entries: BTreeMap<&str, &[u8]> = BTreeMap::new();
    for _ in 0..count {
        let k_len = usize::from(read_u16_be_cursor(&mut cursor)?);
        if k_len == 0 {
            return Err(CTAI_ERR_POLICY_VIOLATION);
        }
        let k_bytes = read_exact_cursor(&mut cursor, k_len)?;
        let k_str = core::str::from_utf8(k_bytes).map_err(|_| CTAI_ERR_MALFORMED_HEADER)?;
        let v_len = usize::try_from(read_u32_be_cursor(&mut cursor)?)
            .map_err(|_| CTAI_ERR_MALFORMED_HEADER)?;
        if v_len == 0 {
            return Err(CTAI_ERR_POLICY_VIOLATION);
        }
        let v_bytes = read_exact_cursor(&mut cursor, v_len)?;
        if entries.insert(k_str, v_bytes).is_some() {
            return Err(CTAI_ERR_POLICY_VIOLATION);
        }
    }
    if !cursor.is_empty() {
        return Err(CTAI_ERR_MALFORMED_HEADER);
    }

    let mut builder = ExpectedContext::builder(&schema);
    for (&k, &v) in &entries {
        if k == "expires_at_unix" {
            let ts = parse_unix_ts_bytes(v).ok_or(CTAI_ERR_POLICY_VIOLATION)?;
            builder = builder.set(k, ts.to_be_bytes()).expires_at_unix_s(ts);
        } else if k == "not_before_unix" {
            let ts = parse_unix_ts_bytes(v).ok_or(CTAI_ERR_POLICY_VIOLATION)?;
            builder = builder.set(k, ts.to_be_bytes()).not_before_unix_s(ts);
        } else {
            builder = builder.set(k, v);
        }
    }

    let ctx = builder.build().map_err(error_to_code)?;
    ctx.to_canonical_aad().map_err(error_to_code)
}

fn check_distinct_out_slots(slots: &[*mut usize; 4]) -> Result<(), i32> {
    let slot_size = core::mem::size_of::<usize>();
    for (i, &a) in slots.iter().enumerate() {
        if a.is_null() {
            return Err(CTAI_ERR_NULL_POINTER);
        }
        if (a as usize).checked_add(slot_size).is_none() {
            return Err(CTAI_ERR_INVALID_ARGUMENT);
        }
        if let Some(rest) = slots.get(i.saturating_add(1)..) {
            for &b in rest {
                if ranges_overlap(a as usize, slot_size, b as usize, slot_size) {
                    return Err(CTAI_ERR_INVALID_ARGUMENT);
                }
            }
        }
    }
    Ok(())
}

fn write_two_out_zeroizing(
    mut buf_a: Zeroizing<Vec<u8>>,
    out_a_ptr: *mut usize,
    out_a_len: *mut usize,
    mut buf_b: Zeroizing<Vec<u8>>,
    out_b_ptr: *mut usize,
    out_b_len: *mut usize,
) -> Result<(), i32> {
    if let Err(code) = check_distinct_out_slots(&[out_a_ptr, out_a_len, out_b_ptr, out_b_len]) {
        zeroize_full_vec(&mut buf_a);
        zeroize_full_vec(&mut buf_b);
        return Err(code);
    }
    write_out_zeroizing(buf_a, out_a_ptr, out_a_len)?;
    if let Err(code) = write_out_zeroizing(buf_b, out_b_ptr, out_b_len) {
        #[allow(unsafe_code)]
        // SAFETY: `out_a_ptr` and `out_a_len` were just verified non-null and written above.
        let (p, l) = unsafe {
            (
                core::ptr::read_unaligned(out_a_ptr),
                core::ptr::read_unaligned(out_a_len),
            )
        };
        dealloc_boxed_slice_zeroize(p as *mut u8, l);
        clear_out_slots(out_a_ptr, out_a_len);
        clear_out_slots(out_b_ptr, out_b_len);
        return Err(code);
    }
    Ok(())
}

fn seal_authenticated_object_prepared_typed<S: EnvelopeSuite>(
    sk: &PreparedSigningKey<S>,
    policy: &MinimumPolicy,
    recip_ek_bytes: &[u8],
    pt: &[u8],
    expected_ctx: &ExpectedContext,
) -> Result<Vec<u8>, i32> {
    let recip_ek = parse_encapsulation_key::<S>(recip_ek_bytes).map_err(error_to_code)?;
    with_v1_drbg(|rng| {
        seal_authenticated_object_prepared(rng, &recip_ek, sk, pt, expected_ctx, policy)
            .map_err(error_to_code)
    })
}

fn seal_authenticated_object_prepared_state(
    suite_id: u16,
    key: &PreparedSigState,
    policy: &MinimumPolicy,
    recip_ek_bytes: &[u8],
    pt: &[u8],
    expected_ctx: &ExpectedContext,
) -> Result<Vec<u8>, i32> {
    if key.suite_id() != suite_id {
        return Err(CTAI_ERR_INVALID_ARGUMENT);
    }
    match key {
        PreparedSigState::Hqc(sk) => {
            seal_authenticated_object_prepared_typed(sk, policy, recip_ek_bytes, pt, expected_ctx)
        }
        PreparedSigState::Frodo(sk) => {
            seal_authenticated_object_prepared_typed(sk, policy, recip_ek_bytes, pt, expected_ctx)
        }
        PreparedSigState::Balanced(sk) => {
            seal_authenticated_object_prepared_typed(sk, policy, recip_ek_bytes, pt, expected_ctx)
        }
        PreparedSigState::TurboMrae(sk) => {
            seal_authenticated_object_prepared_typed(sk, policy, recip_ek_bytes, pt, expected_ctx)
        }
        PreparedSigState::TurboSwMrae(sk) => {
            seal_authenticated_object_prepared_typed(sk, policy, recip_ek_bytes, pt, expected_ctx)
        }
        PreparedSigState::StreamAegis(sk) => {
            seal_authenticated_object_prepared_typed(sk, policy, recip_ek_bytes, pt, expected_ctx)
        }
        PreparedSigState::XWing(sk) => {
            seal_authenticated_object_prepared_typed(sk, policy, recip_ek_bytes, pt, expected_ctx)
        }
        PreparedSigState::Cnsa2(sk) => {
            seal_authenticated_object_prepared_typed(sk, policy, recip_ek_bytes, pt, expected_ctx)
        }
    }
}

fn open_authenticated_object_expanded_typed<S: EnvelopeSuite>(
    dk: &ExpandedDecapsulationKey<S>,
    policy: &MinimumPolicy,
    exp_vk_bytes: &[u8],
    env: &[u8],
    expected_ctx: &ExpectedContext,
) -> Result<Zeroizing<Vec<u8>>, i32> {
    let exp_vk = parse_verifying_key::<S>(exp_vk_bytes).map_err(error_to_code)?;
    open_authenticated_object_expanded(dk, &exp_vk, env, expected_ctx, policy)
        .map_err(error_to_code)
}

fn open_authenticated_object_expanded_state(
    suite_id: u16,
    key: &ExpandedKemState,
    policy: &MinimumPolicy,
    exp_vk_bytes: &[u8],
    env: &[u8],
    expected_ctx: &ExpectedContext,
) -> Result<Zeroizing<Vec<u8>>, i32> {
    if key.suite_id() != suite_id {
        return Err(CTAI_ERR_INVALID_ARGUMENT);
    }
    match key {
        ExpandedKemState::Hqc(dk) => {
            open_authenticated_object_expanded_typed(dk, policy, exp_vk_bytes, env, expected_ctx)
        }
        ExpandedKemState::Frodo(dk) => {
            open_authenticated_object_expanded_typed(dk, policy, exp_vk_bytes, env, expected_ctx)
        }
        ExpandedKemState::Balanced(dk) => {
            open_authenticated_object_expanded_typed(dk, policy, exp_vk_bytes, env, expected_ctx)
        }
        ExpandedKemState::TurboMrae(dk) => {
            open_authenticated_object_expanded_typed(dk, policy, exp_vk_bytes, env, expected_ctx)
        }
        ExpandedKemState::TurboSwMrae(dk) => {
            open_authenticated_object_expanded_typed(dk, policy, exp_vk_bytes, env, expected_ctx)
        }
        ExpandedKemState::StreamAegis(dk) => {
            open_authenticated_object_expanded_typed(dk, policy, exp_vk_bytes, env, expected_ctx)
        }
        ExpandedKemState::XWing(dk) => {
            open_authenticated_object_expanded_typed(dk, policy, exp_vk_bytes, env, expected_ctx)
        }
        ExpandedKemState::Cnsa2(dk) => {
            open_authenticated_object_expanded_typed(dk, policy, exp_vk_bytes, env, expected_ctx)
        }
    }
}

fn open_authenticated_object_expanded_with_receipt_typed<S: EnvelopeSuite>(
    dk: &ExpandedDecapsulationKey<S>,
    policy: &MinimumPolicy,
    exp_vk_bytes: &[u8],
    env: &[u8],
    expected_ctx: &ExpectedContext,
) -> Result<(Zeroizing<Vec<u8>>, Vec<u8>), i32> {
    let exp_vk = parse_verifying_key::<S>(exp_vk_bytes).map_err(error_to_code)?;
    let (pt, rcpt) =
        open_authenticated_object_expanded_with_receipt(dk, &exp_vk, env, expected_ctx, policy)
            .map_err(error_to_code)?;
    let rcpt_bytes = rcpt.to_bytes().map_err(error_to_code)?;
    Ok((pt, rcpt_bytes))
}

fn open_authenticated_object_expanded_with_receipt_state(
    suite_id: u16,
    key: &ExpandedKemState,
    policy: &MinimumPolicy,
    exp_vk_bytes: &[u8],
    env: &[u8],
    expected_ctx: &ExpectedContext,
) -> Result<(Zeroizing<Vec<u8>>, Vec<u8>), i32> {
    if key.suite_id() != suite_id {
        return Err(CTAI_ERR_INVALID_ARGUMENT);
    }
    match key {
        ExpandedKemState::Hqc(dk) => open_authenticated_object_expanded_with_receipt_typed(
            dk,
            policy,
            exp_vk_bytes,
            env,
            expected_ctx,
        ),
        ExpandedKemState::Frodo(dk) => open_authenticated_object_expanded_with_receipt_typed(
            dk,
            policy,
            exp_vk_bytes,
            env,
            expected_ctx,
        ),
        ExpandedKemState::Balanced(dk) => open_authenticated_object_expanded_with_receipt_typed(
            dk,
            policy,
            exp_vk_bytes,
            env,
            expected_ctx,
        ),
        ExpandedKemState::TurboMrae(dk) => open_authenticated_object_expanded_with_receipt_typed(
            dk,
            policy,
            exp_vk_bytes,
            env,
            expected_ctx,
        ),
        ExpandedKemState::TurboSwMrae(dk) => open_authenticated_object_expanded_with_receipt_typed(
            dk,
            policy,
            exp_vk_bytes,
            env,
            expected_ctx,
        ),
        ExpandedKemState::StreamAegis(dk) => open_authenticated_object_expanded_with_receipt_typed(
            dk,
            policy,
            exp_vk_bytes,
            env,
            expected_ctx,
        ),
        ExpandedKemState::XWing(dk) => open_authenticated_object_expanded_with_receipt_typed(
            dk,
            policy,
            exp_vk_bytes,
            env,
            expected_ctx,
        ),
        ExpandedKemState::Cnsa2(dk) => open_authenticated_object_expanded_with_receipt_typed(
            dk,
            policy,
            exp_vk_bytes,
            env,
            expected_ctx,
        ),
    }
}

fn verify_ste_receipt_impl<S: EnvelopeSuite>(
    policy: &MinimumPolicy,
    sender_vk_bytes: &[u8],
    expected_recipient_ek_bytes: &[u8],
    pt: &[u8],
    expected_ctx: &ExpectedContext,
    rcpt_wire: &[u8],
) -> Result<(), i32> {
    let sender_vk = parse_verifying_key::<S>(sender_vk_bytes).map_err(error_to_code)?;
    let expected_recipient_ek =
        parse_encapsulation_key::<S>(expected_recipient_ek_bytes).map_err(error_to_code)?;
    let receipt = SteNonRepudiationReceipt::<S>::from_bytes(rcpt_wire).map_err(error_to_code)?;
    verify_ste_receipt(
        &receipt,
        &sender_vk,
        &expected_recipient_ek,
        pt,
        expected_ctx,
        policy,
    )
    .map_err(error_to_code)
}

#[allow(clippy::too_many_arguments)]
fn verify_fault_hardened_impl<S: EnvelopeSuite>(
    policy: &MinimumPolicy,
    sender_vk_bytes: &[u8],
    env: &[u8],
    detached_msg: Option<&[u8]>,
    aad: &[u8],
    out_ptr_slot: *mut usize,
    out_len_slot: *mut usize,
) -> Result<(), i32> {
    let want_out = match (out_ptr_slot.is_null(), out_len_slot.is_null()) {
        (true, true) => false,
        (false, false) => true,
        _ => return Err(CTAI_ERR_NULL_POINTER),
    };
    let sender_vk = parse_verifying_key::<S>(sender_vk_bytes).map_err(error_to_code)?;
    let msg = verify_signed_envelope_fault_hardened(&sender_vk, env, detached_msg, aad, policy)
        .map_err(error_to_code)?;
    if want_out {
        write_out_vec(msg, out_ptr_slot, out_len_slot)?;
    }
    Ok(())
}

trait AtomicOpenerOps: Send {
    fn push_chunk(&mut self, chunk_wire: &[u8]) -> Result<bool, CtaiError>;
    fn finish_and_commit(&mut self) -> Result<Zeroizing<Vec<u8>>, CtaiError>;
}

/// Owns a strong `Arc<ExpandedDecapsulationKey<S>>` alongside the
/// `AtomicStreamOpener<'static, S, BoundedMemorySink>` borrowing it.
///
/// Drop order invariant: `opener` MUST always be dropped or consumed BEFORE releasing `dk_ptr`.
struct OwnedAtomicStreamOpener<S: EnvelopeSuite> {
    opener: Option<AtomicStreamOpener<'static, S, BoundedMemorySink>>,
    dk_ptr: *const ExpandedDecapsulationKey<S>,
    _marker: PhantomData<Arc<ExpandedDecapsulationKey<S>>>,
}

#[allow(unsafe_code)]
// SAFETY: `ExpandedDecapsulationKey<S>` is `Send + Sync` (pinned via strong `Arc`),
// `BoundedMemorySink` is `Send`, and `AtomicStreamOpener<'_, S, BoundedMemorySink>` is `Send`.
// `dk_ptr` stays valid and immutable until `opener` is dropped or consumed before `drop_backing`.
unsafe impl<S: EnvelopeSuite + Send + Sync> Send for OwnedAtomicStreamOpener<S> {}

impl<S: EnvelopeSuite> OwnedAtomicStreamOpener<S> {
    #[allow(unsafe_code)]
    fn new_expanded(
        dk: Arc<ExpandedDecapsulationKey<S>>,
        expected_ctx: &ExpectedContext,
        policy: MinimumPolicy,
        max_output_bytes: usize,
    ) -> Result<Self, CtaiError> {
        if policy.require_sender_signature {
            return Err(CtaiError::PolicyViolation);
        }
        let sink = BoundedMemorySink::new(max_output_bytes);
        let dk_ptr = Arc::into_raw(dk);
        // SAFETY: `dk_ptr` holds a strong `Arc` keeping the immutable heap allocation pinned
        // until `drop_backing` runs strictly after `opener` is dropped or consumed.
        let dk_ref: &'static ExpandedDecapsulationKey<S> = unsafe { &*dk_ptr };
        match AtomicStreamOpener::new_expanded(dk_ref, expected_ctx, policy, sink) {
            Ok(opener) => Ok(Self {
                opener: Some(opener),
                dk_ptr,
                _marker: PhantomData,
            }),
            Err(err) => {
                // SAFETY: `AtomicStreamOpener::new_expanded` failed, so zero borrows remain.
                unsafe { drop(Arc::from_raw(dk_ptr)) };
                Err(err)
            }
        }
    }

    #[allow(unsafe_code)]
    fn drop_backing(&mut self) {
        let ptr = core::mem::replace(&mut self.dk_ptr, core::ptr::null());
        if !ptr.is_null() {
            // SAFETY: `self.opener` has already been dropped or consumed, so zero references
            // into `ptr` remain. `ptr` originated from `Arc::into_raw` and is freed at most once.
            unsafe { drop(Arc::from_raw(ptr)) };
        }
    }
}

impl<S: EnvelopeSuite + Send + Sync> AtomicOpenerOps for OwnedAtomicStreamOpener<S> {
    fn push_chunk(&mut self, chunk_wire: &[u8]) -> Result<bool, CtaiError> {
        let opener = self
            .opener
            .as_mut()
            .ok_or(CtaiError::StreamStateViolation)?;
        let _staged = opener.push_chunk(chunk_wire)?;
        // `chunk_wire` was just cryptographically authenticated by `opener.push_chunk`.
        // Extract the authenticated `is_final` flag immediately following
        // `common_header || stream_id(16) || chunk_seq(8)`.
        let mut cursor = chunk_wire;
        let _header = parse_header::<S>(&mut cursor)?;
        let is_final_byte = *cursor
            .get(STREAM_CHUNK_ID_BYTES + 8)
            .ok_or(CtaiError::MalformedHeader)?;
        Ok(is_final_byte == 1)
    }

    fn finish_and_commit(&mut self) -> Result<Zeroizing<Vec<u8>>, CtaiError> {
        let opener = self.opener.take().ok_or(CtaiError::StreamStateViolation)?;
        let res = opener.finish_and_commit().map(|(pt, _audit_receipt)| pt);
        self.drop_backing();
        res
    }
}

impl<S: EnvelopeSuite> Drop for OwnedAtomicStreamOpener<S> {
    fn drop(&mut self) {
        // Drop `AtomicStreamOpener` first (aborting & zeroizing uncommitted sink) before releasing `Arc`.
        self.opener = None;
        self.drop_backing();
    }
}

fn atomic_stream_opener_new_expanded_state(
    suite_id: u16,
    key: ExpandedKemState,
    expected_ctx: &ExpectedContext,
    policy: &MinimumPolicy,
    max_output_bytes: usize,
) -> Result<Box<dyn AtomicOpenerOps>, i32> {
    if key.suite_id() != suite_id {
        return Err(CTAI_ERR_INVALID_ARGUMENT);
    }
    if policy.require_sender_signature {
        return Err(CTAI_ERR_POLICY_VIOLATION);
    }
    let opener: Box<dyn AtomicOpenerOps> = match key {
        ExpandedKemState::Hqc(dk) => Box::new(
            OwnedAtomicStreamOpener::new_expanded(dk, expected_ctx, *policy, max_output_bytes)
                .map_err(error_to_code)?,
        ),
        ExpandedKemState::Frodo(dk) => Box::new(
            OwnedAtomicStreamOpener::new_expanded(dk, expected_ctx, *policy, max_output_bytes)
                .map_err(error_to_code)?,
        ),
        ExpandedKemState::Balanced(dk) => Box::new(
            OwnedAtomicStreamOpener::new_expanded(dk, expected_ctx, *policy, max_output_bytes)
                .map_err(error_to_code)?,
        ),
        ExpandedKemState::TurboMrae(dk) => Box::new(
            OwnedAtomicStreamOpener::new_expanded(dk, expected_ctx, *policy, max_output_bytes)
                .map_err(error_to_code)?,
        ),
        ExpandedKemState::TurboSwMrae(dk) => Box::new(
            OwnedAtomicStreamOpener::new_expanded(dk, expected_ctx, *policy, max_output_bytes)
                .map_err(error_to_code)?,
        ),
        ExpandedKemState::StreamAegis(dk) => Box::new(
            OwnedAtomicStreamOpener::new_expanded(dk, expected_ctx, *policy, max_output_bytes)
                .map_err(error_to_code)?,
        ),
        ExpandedKemState::XWing(dk) => Box::new(
            OwnedAtomicStreamOpener::new_expanded(dk, expected_ctx, *policy, max_output_bytes)
                .map_err(error_to_code)?,
        ),
        ExpandedKemState::Cnsa2(dk) => Box::new(
            OwnedAtomicStreamOpener::new_expanded(dk, expected_ctx, *policy, max_output_bytes)
                .map_err(error_to_code)?,
        ),
    };
    Ok(opener)
}

#[cfg(target_arch = "wasm32")]
thread_local! {
    static WASM_ATOMIC_OPENERS: RefCell<SlabTable<Box<dyn AtomicOpenerOps>>> =
        const { RefCell::new(SlabTable::new()) };
    static WASM_ATOMIC_OPENERS_DEFERRED_FREE: RefCell<Vec<u32>> =
        const { RefCell::new(Vec::new()) };
}

#[cfg(target_arch = "wasm32")]
fn insert_atomic_opener(opener: Box<dyn AtomicOpenerOps>) -> Result<u32, i32> {
    let (res, deferred_removed) = WASM_ATOMIC_OPENERS.with(|cell| {
        let mut table = match cell.try_borrow_mut() {
            Ok(t) => t,
            Err(_) => return (Err(CTAI_ERR_STREAM_STATE_VIOLATION), Vec::new()),
        };
        let deferred_removed =
            WASM_ATOMIC_OPENERS_DEFERRED_FREE.with(|q| drain_deferred_frees(&mut table, q));
        let inserted = table.insert(opener, CTAI_ERR_STREAM_STATE_VIOLATION);
        (inserted, deferred_removed)
    });
    drop(deferred_removed);
    res
}

#[cfg(target_arch = "wasm32")]
fn with_atomic_opener_mut<R>(
    handle: u32,
    f: impl FnOnce(&mut dyn AtomicOpenerOps) -> R,
) -> Result<R, i32> {
    WASM_ATOMIC_OPENERS.with(|cell| {
        WASM_ATOMIC_OPENERS_DEFERRED_FREE.with(|q| flush_deferred_frees(cell, q));
    });
    let res = WASM_ATOMIC_OPENERS.with(|cell| {
        let mut table = cell
            .try_borrow_mut()
            .map_err(|_| CTAI_ERR_STREAM_STATE_VIOLATION)?;
        let opener = table
            .get_mut(handle)
            .ok_or(CTAI_ERR_STREAM_STATE_VIOLATION)?;
        Ok(f(&mut **opener))
    });
    WASM_ATOMIC_OPENERS.with(|cell| {
        WASM_ATOMIC_OPENERS_DEFERRED_FREE.with(|q| flush_deferred_frees(cell, q));
    });
    res
}

#[cfg(target_arch = "wasm32")]
fn free_atomic_opener(handle: u32) {
    WASM_ATOMIC_OPENERS.with(|cell| {
        WASM_ATOMIC_OPENERS_DEFERRED_FREE.with(|q| free_or_defer(cell, q, handle));
    });
}

#[cfg(not(target_arch = "wasm32"))]
type AtomicOpenerEntry = Arc<Mutex<Box<dyn AtomicOpenerOps>>>;

#[cfg(not(target_arch = "wasm32"))]
static ATOMIC_OPENERS: Mutex<HandleTable<AtomicOpenerEntry>> = Mutex::new(HandleTable::new());

#[cfg(not(target_arch = "wasm32"))]
fn insert_atomic_opener(opener: Box<dyn AtomicOpenerOps>) -> Result<u32, i32> {
    let entry = Arc::new(Mutex::new(opener));
    let mut table = lock_table(&ATOMIC_OPENERS);
    table.insert(entry)
}

#[cfg(not(target_arch = "wasm32"))]
fn with_atomic_opener_mut<R>(
    handle: u32,
    f: impl FnOnce(&mut dyn AtomicOpenerOps) -> R,
) -> Result<R, i32> {
    let entry = get_handle(&ATOMIC_OPENERS, handle)?;
    let mut opener = match entry.lock() {
        Ok(guard) => guard,
        Err(poisoned) => {
            drop(poisoned);
            remove_handle_if_same(&ATOMIC_OPENERS, handle, &entry);
            return Err(CTAI_ERR_STREAM_STATE_VIOLATION);
        }
    };
    Ok(f(&mut **opener))
}

#[cfg(not(target_arch = "wasm32"))]
fn free_atomic_opener(handle: u32) {
    if handle == 0 {
        return;
    }
    let removed = {
        let mut table = lock_table(&ATOMIC_OPENERS);
        table.entries.remove(&handle)
    };
    drop(removed);
}

/// Validates a flat application-context entry blob (`u32_be(count) || repeat(u16_be(k_len) ||
/// key_utf8 || u32_be(v_len) || val_bytes)`) against `schema_kind` / `schema_version` and emits
/// canonical `CTAI-CTX-v1\0` AAD matching `ExpectedContext::to_canonical_aad()` byte-for-byte.
///
/// # Safety
/// `entries_blob_ptr` must be readable for `entries_blob_len` bytes, and `out_ptr_ptr` /
/// `out_len_ptr` must be writable `usize` output slots (`u32` on `wasm32`).
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ctai_wasm_context_encode_canonical(
    schema_kind: u32,
    schema_version: u32,
    entries_blob_ptr: *const u8,
    entries_blob_len: usize,
    out_ptr_ptr: *mut usize,
    out_len_ptr: *mut usize,
) -> i32 {
    run_ffi(|| {
        prepare_out_slots(out_ptr_ptr, out_len_ptr)?;
        if entries_blob_ptr.is_null() {
            return Err(CTAI_ERR_NULL_POINTER);
        }
        let entries_blob = read_slice(entries_blob_ptr, entries_blob_len)?;
        let canonical = context_encode_canonical_impl(schema_kind, schema_version, entries_blob)?;
        write_out_vec(canonical, out_ptr_ptr, out_len_ptr)
    })
}

/// Seals a sender-authenticated `0x01 SingleRecip` object bound to canonical `CTAI-CTX-v1` AAD
/// using a cached prepared signing key handle (`sender_sig_handle`) and v1.0 `CtaiDrbg`.
///
/// Unconditionally enforces mandatory sender signing regardless of policy defaults.
///
/// # Safety
/// Non-null input pointers must be readable for their declared byte lengths, and `out_ptr_ptr` /
/// `out_len_ptr` must be writable `usize` output slots (`u32` on `wasm32`).
#[allow(unsafe_code, clippy::too_many_arguments)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ctai_wasm_seal_authenticated_object_prepared(
    suite_id: u16,
    policy_preset: u32,
    min_epoch: u32,
    recip_ek_ptr: *const u8,
    recip_ek_len: usize,
    sender_sig_handle: u32,
    pt_ptr: *const u8,
    pt_len: usize,
    ctx_aad_ptr: *const u8,
    ctx_aad_len: usize,
    out_ptr_ptr: *mut usize,
    out_len_ptr: *mut usize,
) -> i32 {
    run_ffi(|| {
        prepare_out_slots(out_ptr_ptr, out_len_ptr)?;
        let policy = build_policy(policy_preset, min_epoch, 1)?;
        if recip_ek_ptr.is_null() || ctx_aad_ptr.is_null() {
            return Err(CTAI_ERR_NULL_POINTER);
        }
        let recip_ek = read_slice(recip_ek_ptr, recip_ek_len)?;
        let pt = read_slice(pt_ptr, pt_len)?;
        let ctx_aad = read_slice(ctx_aad_ptr, ctx_aad_len)?;
        let expected_ctx = ExpectedContext::from_canonical_aad(ctx_aad).map_err(error_to_code)?;
        let env = with_sig_key(sender_sig_handle, |sig_key| {
            seal_authenticated_object_prepared_state(
                suite_id,
                sig_key,
                &policy,
                recip_ek,
                pt,
                &expected_ctx,
            )
        })??;
        write_out_vec(env, out_ptr_ptr, out_len_ptr)
    })
}

/// Opens and authenticates a sender-signed `0x01 SingleRecip` object against a mandatory
/// `expected_sender_vk` and canonical `CTAI-CTX-v1` AAD using a cached expanded KEM key handle.
///
/// Unsigned envelopes are structurally rejected with [`CTAI_ERR_POLICY_VIOLATION`].
///
/// # Safety
/// Non-null input pointers must be readable for their declared byte lengths, and `out_ptr_ptr` /
/// `out_len_ptr` must be writable `usize` output slots (`u32` on `wasm32`).
#[allow(unsafe_code, clippy::too_many_arguments)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ctai_wasm_open_authenticated_object_expanded(
    suite_id: u16,
    policy_preset: u32,
    min_epoch: u32,
    recip_dk_handle: u32,
    expected_sender_vk_ptr: *const u8,
    expected_sender_vk_len: usize,
    env_ptr: *const u8,
    env_len: usize,
    ctx_aad_ptr: *const u8,
    ctx_aad_len: usize,
    out_ptr_ptr: *mut usize,
    out_len_ptr: *mut usize,
) -> i32 {
    run_ffi(|| {
        prepare_out_slots(out_ptr_ptr, out_len_ptr)?;
        let policy = build_policy(policy_preset, min_epoch, 1)?;
        let key = get_kem_key(recip_dk_handle)?;
        if expected_sender_vk_ptr.is_null() || ctx_aad_ptr.is_null() {
            return Err(CTAI_ERR_NULL_POINTER);
        }
        let exp_vk = read_slice(expected_sender_vk_ptr, expected_sender_vk_len)?;
        let env = read_slice(env_ptr, env_len)?;
        let ctx_aad = read_slice(ctx_aad_ptr, ctx_aad_len)?;
        let expected_ctx = ExpectedContext::from_canonical_aad(ctx_aad).map_err(error_to_code)?;
        let pt = open_authenticated_object_expanded_state(
            suite_id,
            &key,
            &policy,
            exp_vk,
            env,
            &expected_ctx,
        )?;
        write_out_zeroizing(pt, out_ptr_ptr, out_len_ptr)
    })
}

/// Opens a sender-signed `0x01 SingleRecip` object using a cached expanded KEM key handle and
/// returns both the verified plaintext and a serialized third-party verifiable
/// `SteNonRepudiationReceipt` (`SteNonRepudiationReceipt::to_bytes()`).
///
/// # Safety
/// Non-null input pointers must be readable for their declared byte lengths, and all four output
/// slots (`out_pt_ptr_ptr`, `out_pt_len_ptr`, `out_rcpt_ptr_ptr`, `out_rcpt_len_ptr`) must be
/// distinct writable `usize` slots (`u32` on `wasm32`).
#[allow(unsafe_code, clippy::too_many_arguments)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ctai_wasm_open_authenticated_object_expanded_with_receipt(
    suite_id: u16,
    policy_preset: u32,
    min_epoch: u32,
    recip_dk_handle: u32,
    expected_sender_vk_ptr: *const u8,
    expected_sender_vk_len: usize,
    env_ptr: *const u8,
    env_len: usize,
    ctx_aad_ptr: *const u8,
    ctx_aad_len: usize,
    out_pt_ptr_ptr: *mut usize,
    out_pt_len_ptr: *mut usize,
    out_rcpt_ptr_ptr: *mut usize,
    out_rcpt_len_ptr: *mut usize,
) -> i32 {
    run_ffi(|| {
        check_distinct_out_ranges(&[
            opt_out_range(out_pt_ptr_ptr, 1),
            opt_out_range(out_pt_len_ptr, 1),
            opt_out_range(out_rcpt_ptr_ptr, 1),
            opt_out_range(out_rcpt_len_ptr, 1),
        ])?;
        clear_out_slots(out_pt_ptr_ptr, out_pt_len_ptr);
        clear_out_slots(out_rcpt_ptr_ptr, out_rcpt_len_ptr);
        check_distinct_out_slots(&[
            out_pt_ptr_ptr,
            out_pt_len_ptr,
            out_rcpt_ptr_ptr,
            out_rcpt_len_ptr,
        ])?;
        let policy = build_policy(policy_preset, min_epoch, 1)?;
        let key = get_kem_key(recip_dk_handle)?;
        if expected_sender_vk_ptr.is_null() || ctx_aad_ptr.is_null() {
            return Err(CTAI_ERR_NULL_POINTER);
        }
        let exp_vk = read_slice(expected_sender_vk_ptr, expected_sender_vk_len)?;
        let env = read_slice(env_ptr, env_len)?;
        let ctx_aad = read_slice(ctx_aad_ptr, ctx_aad_len)?;
        let expected_ctx = ExpectedContext::from_canonical_aad(ctx_aad).map_err(error_to_code)?;
        let (pt, rcpt_bytes) = open_authenticated_object_expanded_with_receipt_state(
            suite_id,
            &key,
            &policy,
            exp_vk,
            env,
            &expected_ctx,
        )?;
        write_two_out_zeroizing(
            pt,
            out_pt_ptr_ptr,
            out_pt_len_ptr,
            Zeroizing::new(rcpt_bytes),
            out_rcpt_ptr_ptr,
            out_rcpt_len_ptr,
        )
    })
}

/// Verifies a serialized `SteNonRepudiationReceipt` over `(plaintext, ctx_aad)` bound to BOTH the
/// sender's public verifying key (`sender_vk`) and the expected recipient's public encapsulation
/// key (`expected_recipient_ek`), requiring zero recipient private key material.
///
/// # Safety
/// Non-null input pointers must be readable for their declared byte lengths.
#[allow(unsafe_code, clippy::too_many_arguments)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ctai_wasm_verify_ste_receipt(
    suite_id: u16,
    policy_preset: u32,
    min_epoch: u32,
    sender_vk_ptr: *const u8,
    sender_vk_len: usize,
    expected_recipient_ek_ptr: *const u8,
    expected_recipient_ek_len: usize,
    pt_ptr: *const u8,
    pt_len: usize,
    ctx_aad_ptr: *const u8,
    ctx_aad_len: usize,
    rcpt_ptr: *const u8,
    rcpt_len: usize,
) -> i32 {
    run_ffi(|| {
        let policy = build_policy(policy_preset, min_epoch, 0)?;
        if sender_vk_ptr.is_null()
            || expected_recipient_ek_ptr.is_null()
            || ctx_aad_ptr.is_null()
            || rcpt_ptr.is_null()
        {
            return Err(CTAI_ERR_NULL_POINTER);
        }
        let sender_vk = read_slice(sender_vk_ptr, sender_vk_len)?;
        let expected_recipient_ek =
            read_slice(expected_recipient_ek_ptr, expected_recipient_ek_len)?;
        let pt = read_slice(pt_ptr, pt_len)?;
        let ctx_aad = read_slice(ctx_aad_ptr, ctx_aad_len)?;
        let rcpt_wire = read_slice(rcpt_ptr, rcpt_len)?;
        let expected_ctx = ExpectedContext::from_canonical_aad(ctx_aad).map_err(error_to_code)?;
        dispatch_suite!(
            suite_id,
            verify_ste_receipt_impl,
            &policy,
            sender_vk,
            expected_recipient_ek,
            pt,
            &expected_ctx,
            rcpt_wire
        )
    })
}

/// Creates an atomic complete-stream opener (`AtomicStreamOpener` + `BoundedMemorySink`) backed
/// by a cached expanded KEM key handle (`recip_dk_handle`) and canonical `CTAI-CTX-v1` AAD.
///
/// `0x04 StreamChunk` / atomic streams authenticate complete-stream integrity under
/// `ExpectedContext` rather than an asymmetric sender signature; passing
/// `require_sender_signature != 0` fails closed with [`CTAI_ERR_POLICY_VIOLATION`].
/// `max_output_bytes == 0` defaults to [`CTAI_DEFAULT_ATOMIC_STREAM_MAX_BYTES`] (`64 MiB`), and
/// values exceeding `256 MiB` are rejected with [`CTAI_ERR_INVALID_ARGUMENT`].
///
/// # Safety
/// `ctx_aad_ptr` must be readable for `ctx_aad_len` bytes and `out_handle_ptr` must be a writable
/// `u32` slot.
#[allow(unsafe_code, clippy::too_many_arguments)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ctai_wasm_atomic_stream_opener_new_expanded(
    suite_id: u16,
    policy_preset: u32,
    min_epoch: u32,
    require_sender_signature: u32,
    recip_dk_handle: u32,
    ctx_aad_ptr: *const u8,
    ctx_aad_len: usize,
    max_output_bytes: usize,
    out_handle_ptr: *mut u32,
) -> i32 {
    run_ffi(|| {
        clear_opt_slot(out_handle_ptr);
        if out_handle_ptr.is_null() || ctx_aad_ptr.is_null() {
            return Err(CTAI_ERR_NULL_POINTER);
        }
        let effective_max = if max_output_bytes == 0 {
            CTAI_DEFAULT_ATOMIC_STREAM_MAX_BYTES
        } else if max_output_bytes > MAX_ATOMIC_STREAM_MAX_BYTES {
            return Err(CTAI_ERR_INVALID_ARGUMENT);
        } else {
            max_output_bytes
        };
        let policy = build_policy(
            policy_preset,
            min_epoch,
            u8::from(require_sender_signature != 0),
        )?;
        let key = get_kem_key(recip_dk_handle)?;
        let ctx_aad = read_slice(ctx_aad_ptr, ctx_aad_len)?;
        let expected_ctx = ExpectedContext::from_canonical_aad(ctx_aad).map_err(error_to_code)?;
        let opener = atomic_stream_opener_new_expanded_state(
            suite_id,
            key,
            &expected_ctx,
            &policy,
            effective_max,
        )?;
        let handle = insert_atomic_opener(opener)?;
        if let Err(code) = write_slot(out_handle_ptr, handle) {
            free_atomic_opener(handle);
            clear_opt_slot(out_handle_ptr);
            return Err(code);
        }
        Ok(())
    })
}

/// Authenticates and stages the next sequential stream chunk into an atomic opener without
/// exposing decrypted plaintext. Writes `1` to `*out_is_final_ptr` (if non-null) when the
/// authenticated chunk carried `is_final == 1`, or `0` otherwise.
///
/// # Safety
/// Non-null `chunk_ptr` must be readable for `chunk_len` bytes, and non-null `out_is_final_ptr`
/// must be writable for `u8`.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ctai_wasm_atomic_stream_push_chunk(
    handle: u32,
    chunk_ptr: *const u8,
    chunk_len: usize,
    out_is_final_ptr: *mut u8,
) -> i32 {
    run_ffi(|| {
        clear_opt_slot(out_is_final_ptr);
        let chunk = read_slice(chunk_ptr, chunk_len)?;
        let is_final = with_atomic_opener_mut(handle, |opener| {
            opener.push_chunk(chunk).map_err(error_to_code)
        })??;
        if !out_is_final_ptr.is_null() {
            write_slot(out_is_final_ptr, u8::from(is_final))?;
        }
        Ok(())
    })
}

/// Verifies stream completion via linear `VerifiedStreamReceipt`, commits the staged memory sink,
/// and returns the full authenticated plaintext. Aborts and zeroizes staged bytes on early call,
/// prior error, or double commit.
///
/// # Safety
/// `out_ptr_ptr` and `out_len_ptr` must be writable `usize` slots (`u32` on `wasm32`).
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ctai_wasm_atomic_stream_finish_and_commit(
    handle: u32,
    out_ptr_ptr: *mut usize,
    out_len_ptr: *mut usize,
) -> i32 {
    run_ffi(|| {
        prepare_out_slots(out_ptr_ptr, out_len_ptr)?;
        let pt = with_atomic_opener_mut(handle, |opener| {
            opener.finish_and_commit().map_err(error_to_code)
        })??;
        write_out_zeroizing(pt, out_ptr_ptr, out_len_ptr)
    })
}

/// Aborts any uncommitted staged buffer (zeroizing memory) and frees an atomic stream opener
/// handle. Safe idempotent no-op on `0` or already-freed handles.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub extern "C" fn ctai_wasm_atomic_stream_opener_free(handle: u32) -> i32 {
    run_ffi(|| {
        free_atomic_opener(handle);
        Ok(())
    })
}

/// Fault-hardened verifier for `0x03 Signed` envelopes executing double-checked verification
/// (`verify_signed_envelope_fault_hardened`).
///
/// Pass `detached_ptr == null && detached_len == 0` for attached envelopes, or a non-null
/// `detached_ptr` (even when `detached_len == 0` for an empty detached payload) for detached ones.
///
/// # Safety
/// Non-null input pointers must be readable for their declared byte lengths, and `out_ptr_ptr` /
/// `out_len_ptr` must both be either null or writable `usize` slots (`u32` on `wasm32`).
#[allow(unsafe_code, clippy::too_many_arguments)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ctai_wasm_verify_fault_hardened(
    suite_id: u16,
    policy_preset: u32,
    min_epoch: u32,
    sender_vk_ptr: *const u8,
    sender_vk_len: usize,
    env_ptr: *const u8,
    env_len: usize,
    detached_ptr: *const u8,
    detached_len: usize,
    aad_ptr: *const u8,
    aad_len: usize,
    out_ptr_ptr: *mut usize,
    out_len_ptr: *mut usize,
) -> i32 {
    run_ffi(|| {
        prepare_opt_out_slots(out_ptr_ptr, out_len_ptr)?;
        let policy = build_policy(policy_preset, min_epoch, 0)?;
        if sender_vk_ptr.is_null() {
            return Err(CTAI_ERR_NULL_POINTER);
        }
        let sender_vk = read_slice(sender_vk_ptr, sender_vk_len)?;
        let env = read_slice(env_ptr, env_len)?;
        let detached_msg = read_opt_slice(detached_ptr, detached_len)?;
        let aad = read_slice(aad_ptr, aad_len)?;
        dispatch_suite!(
            suite_id,
            verify_fault_hardened_impl,
            &policy,
            sender_vk,
            env,
            detached_msg,
            aad,
            out_ptr_ptr,
            out_len_ptr
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[allow(unsafe_code)]
    unsafe fn take_buf(ptr: usize, len: usize) -> Vec<u8> {
        if ptr == 0 || len == 0 {
            return Vec::new();
        }
        // SAFETY: `ptr`/`len` came from a successful `ctai_wasm_*` call in this test.
        let slice = unsafe { core::slice::from_raw_parts(ptr as *const u8, len) };
        let out = slice.to_vec();
        // SAFETY: `ptr`/`len` came from `ctai_wasm_*` and is freed once here.
        unsafe { ctai_wasm_dealloc_zeroize(ptr as *mut u8, len) };
        out
    }

    fn pack_eks(eks: &[&[u8]]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&(eks.len() as u32).to_le_bytes());
        for ek in eks {
            out.extend_from_slice(&(ek.len() as u32).to_le_bytes());
            out.extend_from_slice(ek);
        }
        out
    }

    #[test]
    #[allow(unsafe_code)]
    fn wasm_abi_roundtrips_all_envelope_types_and_policies() {
        for (suite_id, policy_preset) in [
            (0x0101u16, 1u32),
            (0x0102u16, 0u32),
            (0x0103u16, 4u32),
            (0x0201u16, 2u32),
            (0x0301u16, 3u32),
        ] {
            let mut bob_seed = [0u8; 64];
            let mut ek_ptr = 0usize;
            let mut ek_len = 0usize;
            // SAFETY: Pointers point to live stack buffers/slots for this call.
            let kg_rc = unsafe {
                ctai_wasm_kem_keygen(suite_id, 7, bob_seed.as_mut_ptr(), &mut ek_ptr, &mut ek_len)
            };
            assert_eq!(kg_rc, CTAI_OK);
            // SAFETY: Valid buffer returned by `ctai_wasm_kem_keygen`.
            let bob_ek = unsafe { take_buf(ek_ptr, ek_len) };

            let mut alice_seed = [0u8; 64];
            let mut vk_ptr = 0usize;
            let mut vk_len = 0usize;
            // SAFETY: Pointers point to live stack buffers/slots for this call.
            let sg_rc = unsafe {
                ctai_wasm_sig_keygen(
                    suite_id,
                    7,
                    alice_seed.as_mut_ptr(),
                    &mut vk_ptr,
                    &mut vk_len,
                )
            };
            assert_eq!(sg_rc, CTAI_OK);
            // SAFETY: Valid buffer returned by `ctai_wasm_sig_keygen`.
            let alice_vk = unsafe { take_buf(vk_ptr, vk_len) };

            let pt = b"ctai-wasm-abi-roundtrip";
            let aad = b"aad-context";
            let mut env_ptr = 0usize;
            let mut env_len = 0usize;
            // SAFETY: Input slices and output slots are valid for this call.
            let seal_rc = unsafe {
                ctai_wasm_seal(
                    suite_id,
                    policy_preset,
                    7,
                    1,
                    bob_ek.as_ptr(),
                    bob_ek.len(),
                    alice_seed.as_ptr(),
                    7,
                    pt.as_ptr(),
                    pt.len(),
                    aad.as_ptr(),
                    aad.len(),
                    &mut env_ptr,
                    &mut env_len,
                )
            };
            assert_eq!(seal_rc, CTAI_OK);
            // SAFETY: Valid buffer returned by `ctai_wasm_seal`.
            let env = unsafe { take_buf(env_ptr, env_len) };

            let mut hdr_suite = 0u16;
            let mut hdr_type = 0u8;
            let mut hdr_flags = 0u16;
            let mut hdr_epoch = 0u32;
            // SAFETY: Input slice and output pointers are valid for this call.
            let hdr_rc = unsafe {
                ctai_wasm_inspect_header(
                    env.as_ptr(),
                    env.len(),
                    &mut hdr_suite,
                    &mut hdr_type,
                    &mut hdr_flags,
                    &mut hdr_epoch,
                )
            };
            assert_eq!(hdr_rc, CTAI_OK);
            assert_eq!(hdr_suite, suite_id);
            assert_eq!(hdr_type, 0x01);
            assert_eq!(hdr_flags, 0x0004);
            assert_eq!(hdr_epoch, 7);

            let mut out_pt_ptr = 0usize;
            let mut out_pt_len = 0usize;
            // SAFETY: Input slices and output slots are valid for this call.
            let open_rc = unsafe {
                ctai_wasm_open(
                    suite_id,
                    policy_preset,
                    7,
                    1,
                    bob_seed.as_ptr(),
                    7,
                    alice_vk.as_ptr(),
                    alice_vk.len(),
                    env.as_ptr(),
                    env.len(),
                    aad.as_ptr(),
                    aad.len(),
                    &mut out_pt_ptr,
                    &mut out_pt_len,
                )
            };
            assert_eq!(open_rc, CTAI_OK);
            // SAFETY: Valid buffer returned by `ctai_wasm_open`.
            let opened = unsafe { take_buf(out_pt_ptr, out_pt_len) };
            assert_eq!(opened, pt);

            // Tampered AAD fails authentication
            let bad_aad = b"wrong";
            // SAFETY: Input slices and output slots are valid for this call.
            let bad_rc = unsafe {
                ctai_wasm_open(
                    suite_id,
                    policy_preset,
                    7,
                    1,
                    bob_seed.as_ptr(),
                    7,
                    alice_vk.as_ptr(),
                    alice_vk.len(),
                    env.as_ptr(),
                    env.len(),
                    bad_aad.as_ptr(),
                    bad_aad.len(),
                    &mut out_pt_ptr,
                    &mut out_pt_len,
                )
            };
            assert_eq!(bad_rc, CTAI_ERR_AUTHENTICATION_FAILED);
        }
    }

    #[test]
    #[allow(unsafe_code)]
    fn wasm_abi_multi_sign_and_streaming() {
        let suite = 0x0201u16;
        let policy = 2u32;

        let mut alice_seed = [0u8; 64];
        let mut alice_ek_ptr = 0usize;
        let mut alice_ek_len = 0usize;
        // SAFETY: Pointers point to live stack buffers/slots for this call.
        let a_rc = unsafe {
            ctai_wasm_kem_keygen(
                suite,
                1,
                alice_seed.as_mut_ptr(),
                &mut alice_ek_ptr,
                &mut alice_ek_len,
            )
        };
        assert_eq!(a_rc, CTAI_OK);
        // SAFETY: Valid buffer returned by `ctai_wasm_kem_keygen`.
        let alice_ek = unsafe { take_buf(alice_ek_ptr, alice_ek_len) };

        let mut bob_seed = [0u8; 64];
        let mut bob_ek_ptr = 0usize;
        let mut bob_ek_len = 0usize;
        // SAFETY: Pointers point to live stack buffers/slots for this call.
        let b_rc = unsafe {
            ctai_wasm_kem_keygen(
                suite,
                1,
                bob_seed.as_mut_ptr(),
                &mut bob_ek_ptr,
                &mut bob_ek_len,
            )
        };
        assert_eq!(b_rc, CTAI_OK);
        // SAFETY: Valid buffer returned by `ctai_wasm_kem_keygen`.
        let bob_ek = unsafe { take_buf(bob_ek_ptr, bob_ek_len) };

        let packed = pack_eks(&[&alice_ek, &bob_ek]);
        let msg = b"multi-recipient-msg";
        let aad = b"multi-aad";
        let mut menv_ptr = 0usize;
        let mut menv_len = 0usize;
        // SAFETY: Input slices and output slots are valid for this call.
        let ms_rc = unsafe {
            ctai_wasm_multi_seal(
                suite,
                policy,
                1,
                0,
                packed.as_ptr(),
                packed.len(),
                1,
                core::ptr::null(),
                0,
                msg.as_ptr(),
                msg.len(),
                aad.as_ptr(),
                aad.len(),
                &mut menv_ptr,
                &mut menv_len,
            )
        };
        assert_eq!(ms_rc, CTAI_OK);
        // SAFETY: Valid buffer returned by `ctai_wasm_multi_seal`.
        let menv = unsafe { take_buf(menv_ptr, menv_len) };

        let mut pt_ptr = 0usize;
        let mut pt_len = 0usize;
        // SAFETY: Input slices and output slots are valid for this call.
        let mo_rc = unsafe {
            ctai_wasm_multi_open(
                suite,
                policy,
                1,
                0,
                bob_seed.as_ptr(),
                1,
                core::ptr::null(),
                0,
                menv.as_ptr(),
                menv.len(),
                aad.as_ptr(),
                aad.len(),
                &mut pt_ptr,
                &mut pt_len,
            )
        };
        assert_eq!(mo_rc, CTAI_OK);
        // SAFETY: Valid buffer returned by `ctai_wasm_multi_open`.
        let recovered = unsafe { take_buf(pt_ptr, pt_len) };
        assert_eq!(recovered, msg);

        // Detached signature over empty payload
        let mut sig_seed = [0u8; 64];
        let mut vk_ptr = 0usize;
        let mut vk_len = 0usize;
        // SAFETY: Pointers point to live stack buffers/slots for this call.
        let sk_rc = unsafe {
            ctai_wasm_sig_keygen(suite, 1, sig_seed.as_mut_ptr(), &mut vk_ptr, &mut vk_len)
        };
        assert_eq!(sk_rc, CTAI_OK);
        // SAFETY: Valid buffer returned by `ctai_wasm_sig_keygen`.
        let vk = unsafe { take_buf(vk_ptr, vk_len) };

        let mut senv_ptr = 0usize;
        let mut senv_len = 0usize;
        // SAFETY: Input slices and output slots are valid for this call.
        let sign_rc = unsafe {
            ctai_wasm_sign(
                suite,
                policy,
                1,
                sig_seed.as_ptr(),
                1,
                core::ptr::null(),
                0,
                aad.as_ptr(),
                aad.len(),
                1,
                &mut senv_ptr,
                &mut senv_len,
            )
        };
        assert_eq!(sign_rc, CTAI_OK);
        // SAFETY: Valid buffer returned by `ctai_wasm_sign`.
        let senv = unsafe { take_buf(senv_ptr, senv_len) };

        // SAFETY: Input slices are valid and null output slots opt out of payload return.
        let ver_rc = unsafe {
            ctai_wasm_verify(
                suite,
                policy,
                1,
                vk.as_ptr(),
                vk.len(),
                senv.as_ptr(),
                senv.len(),
                core::ptr::null(),
                0,
                1,
                aad.as_ptr(),
                aad.len(),
                core::ptr::null_mut(),
                core::ptr::null_mut(),
            )
        };
        assert_eq!(ver_rc, CTAI_OK);

        // Streaming sealer & opener
        let mut st_status = -99i32;
        // SAFETY: Input slices and `st_status` pointer are valid for this call.
        let sealer = unsafe {
            ctai_wasm_stream_sealer_new(
                suite,
                policy,
                1,
                0,
                alice_ek.as_ptr(),
                alice_ek.len(),
                aad.as_ptr(),
                aad.len(),
                &mut st_status,
            )
        };
        assert_ne!(sealer, 0);
        assert_eq!(st_status, CTAI_OK);

        let mut c0_ptr = 0usize;
        let mut c0_len = 0usize;
        // SAFETY: Input slice and output slots are valid for this call.
        let c0_rc = unsafe {
            ctai_wasm_stream_sealer_seal_chunk(
                sealer,
                b"part0-".as_ptr(),
                6,
                0,
                &mut c0_ptr,
                &mut c0_len,
            )
        };
        assert_eq!(c0_rc, CTAI_OK);
        // SAFETY: Valid buffer returned by `ctai_wasm_stream_sealer_seal_chunk`.
        let c0 = unsafe { take_buf(c0_ptr, c0_len) };

        let mut c1_ptr = 0usize;
        let mut c1_len = 0usize;
        // SAFETY: Input slice and output slots are valid for this call.
        let c1_rc = unsafe {
            ctai_wasm_stream_sealer_seal_chunk(
                sealer,
                b"part1".as_ptr(),
                5,
                1,
                &mut c1_ptr,
                &mut c1_len,
            )
        };
        assert_eq!(c1_rc, CTAI_OK);
        // SAFETY: Valid buffer returned by `ctai_wasm_stream_sealer_seal_chunk`.
        let c1 = unsafe { take_buf(c1_ptr, c1_len) };
        ctai_wasm_stream_sealer_free(sealer);

        // Premature finish on a partial stream fails with StreamStateViolation (consuming opener)
        // SAFETY: Seed pointer, AAD slice, and status pointer are valid for this call.
        let trunc_opener = unsafe {
            ctai_wasm_stream_opener_new(
                suite,
                policy,
                1,
                0,
                alice_seed.as_ptr(),
                1,
                aad.as_ptr(),
                aad.len(),
                &mut st_status,
            )
        };
        assert_ne!(trunc_opener, 0);
        assert_eq!(st_status, CTAI_OK);
        let mut tp0_ptr = 0usize;
        let mut tp0_len = 0usize;
        // SAFETY: Input slice and output slots are valid for this call.
        let tp0_rc = unsafe {
            ctai_wasm_stream_opener_open_chunk(
                trunc_opener,
                c0.as_ptr(),
                c0.len(),
                &mut tp0_ptr,
                &mut tp0_len,
            )
        };
        assert_eq!(tp0_rc, CTAI_OK);
        // SAFETY: Valid buffer returned by `ctai_wasm_stream_opener_open_chunk`.
        let tp0 = unsafe { take_buf(tp0_ptr, tp0_len) };
        assert_eq!(tp0, b"part0-");
        assert_eq!(
            ctai_wasm_stream_opener_finish(trunc_opener),
            CTAI_ERR_STREAM_STATE_VIOLATION
        );
        ctai_wasm_stream_opener_free(trunc_opener);

        // SAFETY: Seed pointer, AAD slice, and status pointer are valid for this call.
        let opener = unsafe {
            ctai_wasm_stream_opener_new(
                suite,
                policy,
                1,
                0,
                alice_seed.as_ptr(),
                1,
                aad.as_ptr(),
                aad.len(),
                &mut st_status,
            )
        };
        assert_ne!(opener, 0);
        assert_eq!(st_status, CTAI_OK);

        let mut p0_ptr = 0usize;
        let mut p0_len = 0usize;
        // SAFETY: Input slice and output slots are valid for this call.
        let p0_rc = unsafe {
            ctai_wasm_stream_opener_open_chunk(
                opener,
                c0.as_ptr(),
                c0.len(),
                &mut p0_ptr,
                &mut p0_len,
            )
        };
        assert_eq!(p0_rc, CTAI_OK);
        // SAFETY: Valid buffer returned by `ctai_wasm_stream_opener_open_chunk`.
        let p0 = unsafe { take_buf(p0_ptr, p0_len) };

        let mut p1_ptr = 0usize;
        let mut p1_len = 0usize;
        // SAFETY: Input slice and output slots are valid for this call.
        let p1_rc = unsafe {
            ctai_wasm_stream_opener_open_chunk(
                opener,
                c1.as_ptr(),
                c1.len(),
                &mut p1_ptr,
                &mut p1_len,
            )
        };
        assert_eq!(p1_rc, CTAI_OK);
        // SAFETY: Valid buffer returned by `ctai_wasm_stream_opener_open_chunk`.
        let p1 = unsafe { take_buf(p1_ptr, p1_len) };
        assert_eq!(ctai_wasm_stream_opener_finish(opener), CTAI_OK);
        assert_eq!(
            ctai_wasm_stream_opener_finish(opener),
            CTAI_ERR_STREAM_STATE_VIOLATION
        );
        ctai_wasm_stream_opener_free(opener);

        assert_eq!(p0, b"part0-");
        assert_eq!(p1, b"part1");
    }

    #[test]
    #[allow(unsafe_code)]
    fn wasm_alloc_and_dealloc_zeroize_smoke() {
        let ptr = ctai_wasm_alloc(128);
        assert!(!ptr.is_null());
        // SAFETY: `ptr` was allocated with length 128 by `ctai_wasm_alloc`.
        unsafe { ctai_wasm_dealloc_zeroize(ptr, 128) };
        assert!(ctai_wasm_alloc(0).is_null());
        // SAFETY: NULL with length 0 is a documented safe no-op.
        unsafe { ctai_wasm_free_buf(core::ptr::null_mut(), 0) };
        assert!(!ctai_wasm_version_ptr().is_null());
        assert!(ctai_wasm_version_len() > 0);
    }

    #[test]
    #[allow(unsafe_code)]
    fn wasm_stream_rejects_require_sender_signature_and_zeroizes_output_capacity() {
        let mut seed = [0u8; 64];
        let mut ek_ptr = 0usize;
        let mut ek_len = 0usize;
        // SAFETY: Stack buffers and output slots are valid for this call.
        let kg_rc =
            unsafe { ctai_wasm_kem_keygen(0x0201, 1, seed.as_mut_ptr(), &mut ek_ptr, &mut ek_len) };
        assert_eq!(kg_rc, CTAI_OK);
        // SAFETY: Valid buffer returned by `ctai_wasm_kem_keygen`.
        let ek = unsafe { take_buf(ek_ptr, ek_len) };

        let exp = ctai_primitives::ExperimentalSuiteAccess::acknowledge_non_v1_profile();
        let sig_pol = MinimumPolicy::interop_xwing(1, &exp).with_require_sender_signature(true);

        assert_eq!(
            stream_sealer_new_impl::<CtaiInteropXWing>(&sig_pol, &ek, b"aad").err(),
            Some(CTAI_ERR_POLICY_VIOLATION)
        );
        assert_eq!(
            stream_opener_new_impl::<CtaiInteropXWing>(&sig_pol, Zeroizing::new(seed), 1, b"aad")
                .err(),
            Some(CTAI_ERR_POLICY_VIOLATION)
        );
        assert_eq!(
            OwnedStreamOpener::<CtaiInteropXWing>::new(
                DecapsulationSeed::from_seed(seed, 1),
                b"aad".to_vec(),
                sig_pol,
            )
            .err(),
            Some(CtaiError::PolicyViolation)
        );

        for req_sig in [1u8, 2u8] {
            let mut st_status = CTAI_OK;
            // SAFETY: Stack pointers and slices are valid for this call.
            let sealer = unsafe {
                ctai_wasm_stream_sealer_new(
                    0x0201,
                    2,
                    1,
                    req_sig,
                    ek.as_ptr(),
                    ek.len(),
                    b"aad".as_ptr(),
                    3,
                    &mut st_status,
                )
            };
            assert_eq!(sealer, 0);
            assert_eq!(st_status, CTAI_ERR_POLICY_VIOLATION);

            st_status = CTAI_OK;
            // SAFETY: Stack pointers and slices are valid for this call.
            let opener = unsafe {
                ctai_wasm_stream_opener_new(
                    0x0201,
                    2,
                    1,
                    req_sig,
                    seed.as_ptr(),
                    1,
                    b"aad".as_ptr(),
                    3,
                    &mut st_status,
                )
            };
            assert_eq!(opener, 0);
            assert_eq!(st_status, CTAI_ERR_POLICY_VIOLATION);
        }

        let mut spare_empty = Zeroizing::new(Vec::with_capacity(32));
        spare_empty.extend_from_slice(&[0x5Au8; 16]);
        spare_empty.clear();
        let mut out_ptr = 99usize;
        let mut out_len = 99usize;
        assert_eq!(
            write_out_zeroizing(spare_empty, &mut out_ptr, &mut out_len),
            Ok(())
        );
        assert_eq!(out_ptr, 0);
        assert_eq!(out_len, 0);

        let mut spare_non_empty = Zeroizing::new(Vec::with_capacity(64));
        spare_non_empty.extend_from_slice(b"secret-payload");
        assert_eq!(
            write_out_zeroizing(spare_non_empty, &mut out_ptr, &mut out_len),
            Ok(())
        );
        assert_ne!(out_ptr, 0);
        assert_eq!(out_len, 14);
        // SAFETY: Valid buffer returned by `write_out_zeroizing`.
        let copied = unsafe { take_buf(out_ptr, out_len) };
        assert_eq!(copied, b"secret-payload");
    }

    #[test]
    #[allow(unsafe_code)]
    fn wasm_clears_out_slots_on_error_and_checks_pointer_overflow() {
        let mut seed_buf = [0xA5u8; 64];
        let mut ptr_slot = 0xDEAD_BEEFusize;
        let mut len_slot = 1234usize;
        // SAFETY: Output buffers/slots are valid stack memory for this call.
        let rc = unsafe {
            ctai_wasm_kem_keygen(
                0x9999,
                1,
                seed_buf.as_mut_ptr(),
                &mut ptr_slot,
                &mut len_slot,
            )
        };
        assert_eq!(rc, CTAI_ERR_INVALID_ARGUMENT);
        assert_eq!(seed_buf, [0u8; 64]);
        assert_eq!(ptr_slot, 0);
        assert_eq!(len_slot, 0);

        seed_buf = [0x5Au8; 64];
        ptr_slot = 0xDEAD_BEEFusize;
        len_slot = 4321usize;
        // SAFETY: Output buffers/slots are valid stack memory for this call.
        let rc = unsafe {
            ctai_wasm_sig_keygen(
                0x9999,
                1,
                seed_buf.as_mut_ptr(),
                &mut ptr_slot,
                &mut len_slot,
            )
        };
        assert_eq!(rc, CTAI_ERR_INVALID_ARGUMENT);
        assert_eq!(seed_buf, [0u8; 64]);
        assert_eq!(ptr_slot, 0);
        assert_eq!(len_slot, 0);

        // Partial NULL in kem_keygen still clears valid slots
        seed_buf = [0x3Cu8; 64];
        ptr_slot = 99;
        // SAFETY: `seed_buf` and `ptr_slot` are valid; `out_ek_len_slot` is intentionally null.
        let rc = unsafe {
            ctai_wasm_kem_keygen(
                0x0201,
                1,
                seed_buf.as_mut_ptr(),
                &mut ptr_slot,
                core::ptr::null_mut(),
            )
        };
        assert_eq!(rc, CTAI_ERR_NULL_POINTER);
        assert_eq!(seed_buf, [0u8; 64]);
        assert_eq!(ptr_slot, 0);

        // Out slots cleared on error across seal/open/multi/sign/verify/stream/inspect_header
        ptr_slot = 0x1111usize;
        len_slot = 0x2222usize;
        // SAFETY: Output slots are valid; invalid policy fails early.
        assert_eq!(
            unsafe {
                ctai_wasm_seal(
                    0x0201,
                    99,
                    1,
                    0,
                    b"ek".as_ptr(),
                    2,
                    core::ptr::null(),
                    1,
                    b"pt".as_ptr(),
                    2,
                    core::ptr::null(),
                    0,
                    &mut ptr_slot,
                    &mut len_slot,
                )
            },
            CTAI_ERR_INVALID_ARGUMENT
        );
        assert_eq!((ptr_slot, len_slot), (0, 0));

        ptr_slot = 0x1111usize;
        len_slot = 0x2222usize;
        // SAFETY: Output slots are valid.
        assert_eq!(
            unsafe {
                ctai_wasm_open(
                    0x0201,
                    99,
                    1,
                    0,
                    seed_buf.as_ptr(),
                    1,
                    core::ptr::null(),
                    0,
                    b"env".as_ptr(),
                    3,
                    core::ptr::null(),
                    0,
                    &mut ptr_slot,
                    &mut len_slot,
                )
            },
            CTAI_ERR_INVALID_ARGUMENT
        );
        assert_eq!((ptr_slot, len_slot), (0, 0));

        ptr_slot = 0x1111usize;
        len_slot = 0x2222usize;
        // SAFETY: Output slots are valid.
        assert_eq!(
            unsafe {
                ctai_wasm_multi_seal(
                    0x0201,
                    99,
                    1,
                    0,
                    b"packed".as_ptr(),
                    6,
                    0,
                    core::ptr::null(),
                    1,
                    b"pt".as_ptr(),
                    2,
                    core::ptr::null(),
                    0,
                    &mut ptr_slot,
                    &mut len_slot,
                )
            },
            CTAI_ERR_INVALID_ARGUMENT
        );
        assert_eq!((ptr_slot, len_slot), (0, 0));

        ptr_slot = 0x1111usize;
        len_slot = 0x2222usize;
        // SAFETY: Output slots are valid.
        assert_eq!(
            unsafe {
                ctai_wasm_multi_open(
                    0x0201,
                    99,
                    1,
                    0,
                    seed_buf.as_ptr(),
                    1,
                    core::ptr::null(),
                    0,
                    b"env".as_ptr(),
                    3,
                    core::ptr::null(),
                    0,
                    &mut ptr_slot,
                    &mut len_slot,
                )
            },
            CTAI_ERR_INVALID_ARGUMENT
        );
        assert_eq!((ptr_slot, len_slot), (0, 0));

        ptr_slot = 0x1111usize;
        len_slot = 0x2222usize;
        // SAFETY: Output slots are valid.
        assert_eq!(
            unsafe {
                ctai_wasm_sign(
                    0x0201,
                    99,
                    1,
                    seed_buf.as_ptr(),
                    1,
                    b"msg".as_ptr(),
                    3,
                    core::ptr::null(),
                    0,
                    0,
                    &mut ptr_slot,
                    &mut len_slot,
                )
            },
            CTAI_ERR_INVALID_ARGUMENT
        );
        assert_eq!((ptr_slot, len_slot), (0, 0));

        ptr_slot = 0x1111usize;
        len_slot = 0x2222usize;
        // SAFETY: Output slots are valid.
        assert_eq!(
            unsafe {
                ctai_wasm_verify(
                    0x0201,
                    99,
                    1,
                    b"vk".as_ptr(),
                    2,
                    b"env".as_ptr(),
                    3,
                    core::ptr::null(),
                    0,
                    0,
                    core::ptr::null(),
                    0,
                    &mut ptr_slot,
                    &mut len_slot,
                )
            },
            CTAI_ERR_INVALID_ARGUMENT
        );
        assert_eq!((ptr_slot, len_slot), (0, 0));

        ptr_slot = 0x1111usize;
        len_slot = 0x2222usize;
        // SAFETY: Output slots are valid; handle 0 is invalid.
        assert_eq!(
            unsafe {
                ctai_wasm_stream_sealer_seal_chunk(
                    0,
                    b"pt".as_ptr(),
                    2,
                    1,
                    &mut ptr_slot,
                    &mut len_slot,
                )
            },
            CTAI_ERR_STREAM_STATE_VIOLATION
        );
        assert_eq!((ptr_slot, len_slot), (0, 0));

        ptr_slot = 0x1111usize;
        len_slot = 0x2222usize;
        // SAFETY: Output slots are valid; handle 0 is invalid.
        assert_eq!(
            unsafe {
                ctai_wasm_stream_opener_open_chunk(
                    0,
                    b"ct".as_ptr(),
                    2,
                    &mut ptr_slot,
                    &mut len_slot,
                )
            },
            CTAI_ERR_STREAM_STATE_VIOLATION
        );
        assert_eq!((ptr_slot, len_slot), (0, 0));

        let mut hdr_suite = 0xBEEFu16;
        let mut hdr_type = 0xAAu8;
        let mut hdr_flags = 0x5555u16;
        let mut hdr_epoch = 0xDEAD_BEEFu32;
        // SAFETY: Output pointers and short slice are valid for this call.
        assert_eq!(
            unsafe {
                ctai_wasm_inspect_header(
                    b"bad".as_ptr(),
                    3,
                    &mut hdr_suite,
                    &mut hdr_type,
                    &mut hdr_flags,
                    &mut hdr_epoch,
                )
            },
            CTAI_ERR_MALFORMED_HEADER
        );
        assert_eq!((hdr_suite, hdr_type, hdr_flags, hdr_epoch), (0, 0, 0, 0));

        // Pointer + length arithmetic wraparound check
        let near_end = (usize::MAX - 4) as *const u8;
        assert_eq!(
            read_slice(near_end, 16).err(),
            Some(CTAI_ERR_INVALID_ARGUMENT)
        );
        assert_eq!(
            read_opt_slice(near_end, 16).err(),
            Some(CTAI_ERR_INVALID_ARGUMENT)
        );
    }

    #[test]
    #[allow(unsafe_code)]
    fn wasm_handle_table_wraparound_concurrency_and_poison_recovery() {
        let mut table: HandleTable<u8> = HandleTable {
            next_id: u32::MAX,
            entries: BTreeMap::new(),
        };
        assert_eq!(table.insert(1), Ok(u32::MAX));
        assert_eq!(table.insert(2), Ok(1));
        assert_eq!(table.insert(3), Ok(2));

        // Poisoned global table mutex recovers cleanly via `lock_table`
        let local_table: Mutex<HandleTable<u8>> = Mutex::new(HandleTable::new());
        let _ = catch_unwind(AssertUnwindSafe(|| {
            let mut g = lock_table(&local_table);
            let _ = g.insert(42);
            assert_eq!(0, 1);
        }));
        assert!(local_table.is_poisoned());
        {
            let mut recovered = lock_table(&local_table);
            assert_eq!(recovered.insert(43), Ok(2));
        }

        // Poisoned per-handle stream mutex is removed cleanly and fails closed
        let mut seed = [0u8; 64];
        let mut ek_ptr = 0usize;
        let mut ek_len = 0usize;
        // SAFETY: Stack buffers and output slots are valid for this call.
        let kg_rc =
            unsafe { ctai_wasm_kem_keygen(0x0201, 1, seed.as_mut_ptr(), &mut ek_ptr, &mut ek_len) };
        assert_eq!(kg_rc, CTAI_OK);
        // SAFETY: Valid buffer returned by `ctai_wasm_kem_keygen`.
        let ek = unsafe { take_buf(ek_ptr, ek_len) };

        let mut st_status = -99i32;
        // SAFETY: Input slices and status slot are valid.
        let sealer_id = unsafe {
            ctai_wasm_stream_sealer_new(
                0x0201,
                2,
                1,
                0,
                ek.as_ptr(),
                ek.len(),
                b"aad".as_ptr(),
                3,
                &mut st_status,
            )
        };
        assert_ne!(sealer_id, 0);
        assert_eq!(st_status, CTAI_OK);

        let entry_res = get_handle(&SEALERS, sealer_id);
        assert!(entry_res.is_ok());
        if let Ok(entry) = entry_res {
            let _ = catch_unwind(AssertUnwindSafe(|| {
                if let Ok(_guard) = entry.lock() {
                    assert_eq!(0, 1);
                }
            }));
            assert!(entry.is_poisoned());
        }

        let mut out_ptr = 123usize;
        let mut out_len = 456usize;
        // SAFETY: Output slots and plaintext slice are valid.
        let chunk_rc = unsafe {
            ctai_wasm_stream_sealer_seal_chunk(
                sealer_id,
                b"hello".as_ptr(),
                5,
                1,
                &mut out_ptr,
                &mut out_len,
            )
        };
        assert_eq!(chunk_rc, CTAI_ERR_STREAM_STATE_VIOLATION);
        assert_eq!((out_ptr, out_len), (0, 0));
        // Poisoned entry was evicted from the handle table
        assert_eq!(
            get_handle(&SEALERS, sealer_id).err(),
            Some(CTAI_ERR_STREAM_STATE_VIOLATION)
        );
        ctai_wasm_stream_sealer_free(sealer_id);

        // Concurrent stream sealing & opening works without holding global table lock
        // SAFETY: Input slices and status slot are valid.
        let s1 = unsafe {
            ctai_wasm_stream_sealer_new(
                0x0201,
                2,
                1,
                0,
                ek.as_ptr(),
                ek.len(),
                b"c".as_ptr(),
                1,
                &mut st_status,
            )
        };
        assert_ne!(s1, 0);
        // SAFETY: Input slices and status slot are valid.
        let s2 = unsafe {
            ctai_wasm_stream_sealer_new(
                0x0201,
                2,
                1,
                0,
                ek.as_ptr(),
                ek.len(),
                b"c".as_ptr(),
                1,
                &mut st_status,
            )
        };
        assert_ne!(s2, 0);

        let (r1, r2) = std::thread::scope(|scope| {
            let h1 = scope.spawn(move || {
                let mut p = 0usize;
                let mut l = 0usize;
                // SAFETY: Static byte slice and stack slots are valid.
                let rc = unsafe {
                    ctai_wasm_stream_sealer_seal_chunk(s1, b"t1".as_ptr(), 2, 1, &mut p, &mut l)
                };
                // SAFETY: Buffer allocated by `ctai_wasm_stream_sealer_seal_chunk` when `rc == CTAI_OK`.
                let buf = if rc == CTAI_OK {
                    Some(unsafe { take_buf(p, l) })
                } else {
                    None
                };
                (rc, buf)
            });
            let h2 = scope.spawn(move || {
                let mut p = 0usize;
                let mut l = 0usize;
                // SAFETY: Static byte slice and stack slots are valid.
                let rc = unsafe {
                    ctai_wasm_stream_sealer_seal_chunk(s2, b"t2".as_ptr(), 2, 1, &mut p, &mut l)
                };
                // SAFETY: Buffer allocated by `ctai_wasm_stream_sealer_seal_chunk` when `rc == CTAI_OK`.
                let buf = if rc == CTAI_OK {
                    Some(unsafe { take_buf(p, l) })
                } else {
                    None
                };
                (rc, buf)
            });
            (h1.join(), h2.join())
        });
        assert!(matches!(r1, Ok((CTAI_OK, Some(_)))));
        assert!(matches!(r2, Ok((CTAI_OK, Some(_)))));
        ctai_wasm_stream_sealer_free(s1);
        ctai_wasm_stream_sealer_free(s2);
    }

    #[test]
    fn wasm_slab_table_generation_and_aba_protection() {
        assert_eq!(SlabTable::<u32>::INDEX_BITS, 14);
        assert_eq!(SlabTable::<u32>::MAX_SLOTS, 16_384);
        assert_eq!(SlabTable::<u32>::MAX_GEN, 0x3_FFFF);

        let mut slab: SlabTable<u32> = SlabTable::new();
        assert!(slab.get(0).is_none());
        assert!(slab.remove(0).is_none());

        let h0 = slab.insert(10, CTAI_ERR_INVALID_ARGUMENT).unwrap_or(0);
        let h1 = slab.insert(20, CTAI_ERR_INVALID_ARGUMENT).unwrap_or(0);
        let h2 = slab.insert(30, CTAI_ERR_INVALID_ARGUMENT).unwrap_or(0);
        assert_ne!(h0, 0);
        assert_ne!(h1, 0);
        assert_ne!(h2, 0);
        assert_eq!(h0 & SlabTable::<u32>::INDEX_MASK, 0);
        assert_eq!(h1 & SlabTable::<u32>::INDEX_MASK, 1);
        assert_eq!(h2 & SlabTable::<u32>::INDEX_MASK, 2);
        assert_eq!(slab.get(h0), Some(&10));
        assert_eq!(slab.get(h1), Some(&20));
        assert_eq!(slab.get(h2), Some(&30));

        // Removing h0 then h1 invalidates both; double-remove returns None
        assert_eq!(slab.remove(h0), Some(10));
        assert_eq!(slab.remove(h1), Some(20));
        assert!(slab.get(h0).is_none());
        assert!(slab.remove(h0).is_none());
        assert!(slab.get(h1).is_none());

        // FIFO reuse must hand out slot 0 before slot 1, with bumped generations (no ABA)
        let h3 = slab.insert(40, CTAI_ERR_INVALID_ARGUMENT).unwrap_or(0);
        let h4 = slab.insert(50, CTAI_ERR_INVALID_ARGUMENT).unwrap_or(0);
        assert_eq!(h3 & SlabTable::<u32>::INDEX_MASK, 0);
        assert_eq!(h3 >> SlabTable::<u32>::INDEX_BITS, 2);
        assert_eq!(h4 & SlabTable::<u32>::INDEX_MASK, 1);
        assert_eq!(h4 >> SlabTable::<u32>::INDEX_BITS, 2);
        assert_ne!(h3, h0);
        assert_ne!(h4, h1);
        assert!(slab.get(h0).is_none());
        assert!(slab.get(h1).is_none());
        assert_eq!(slab.get(h3), Some(&40));
        assert_eq!(slab.get(h4), Some(&50));
        assert_eq!(slab.get(h2), Some(&30));

        // Exhausting MAX_GEN permanently retires slot 0 so stale handles can never alias it
        let mut retire_slab: SlabTable<u32> = SlabTable::new();
        let first = retire_slab
            .insert(77, CTAI_ERR_INVALID_ARGUMENT)
            .unwrap_or(0);
        assert_eq!(first & SlabTable::<u32>::INDEX_MASK, 0);
        assert_eq!(first >> SlabTable::<u32>::INDEX_BITS, 1);

        let mut cur = first;
        let max_gen = SlabTable::<u32>::MAX_GEN;
        for expected_gen in 1..=max_gen {
            assert_ne!(cur, 0);
            assert_eq!(cur & SlabTable::<u32>::INDEX_MASK, 0);
            assert_eq!(cur >> SlabTable::<u32>::INDEX_BITS, expected_gen);
            assert_eq!(retire_slab.get(cur), Some(&77));
            assert_eq!(retire_slab.remove(cur), Some(77));
            assert!(retire_slab.get(cur).is_none());
            assert!(retire_slab.get(first).is_none());
            if expected_gen < max_gen {
                cur = retire_slab
                    .insert(77, CTAI_ERR_INVALID_ARGUMENT)
                    .unwrap_or(0);
            }
        }

        // Slot 0 is now permanently retired (generation == 0) and next insert allocates slot 1
        assert_eq!(retire_slab.slots.first().map(|s| s.generation), Some(0));
        assert!(retire_slab.get(first).is_none());
        assert!(retire_slab.get(cur).is_none());
        assert!(retire_slab.remove(first).is_none());
        assert!(retire_slab.remove(cur).is_none());

        let fresh = retire_slab
            .insert(88, CTAI_ERR_INVALID_ARGUMENT)
            .unwrap_or(0);
        assert_ne!(fresh, 0);
        assert_eq!(fresh & SlabTable::<u32>::INDEX_MASK, 1);
        assert_eq!(fresh >> SlabTable::<u32>::INDEX_BITS, 1);
        assert_eq!(retire_slab.get(fresh), Some(&88));
    }

    #[test]
    #[allow(unsafe_code)]
    fn wasm_cached_keys_open_multi_seal_sign_and_cached_matrix_a() {
        for (suite_id, policy_preset, use_cached_matrix_a) in [
            (0x0102u16, 0u32, true),
            (0x0201u16, 2u32, false),
            (0x0201u16, 2u32, true),
        ] {
            let mut bob_seed = [0u8; 64];
            let mut bob_ek_ptr = 0usize;
            let mut bob_ek_len = 0usize;
            // SAFETY: Stack buffers and output slots are valid for this call.
            assert_eq!(
                unsafe {
                    ctai_wasm_kem_keygen(
                        suite_id,
                        5,
                        bob_seed.as_mut_ptr(),
                        &mut bob_ek_ptr,
                        &mut bob_ek_len,
                    )
                },
                CTAI_OK
            );
            // SAFETY: Valid buffer returned by `ctai_wasm_kem_keygen`.
            let bob_ek = unsafe { take_buf(bob_ek_ptr, bob_ek_len) };

            let mut alice_seed = [0u8; 64];
            let mut alice_vk_ptr = 0usize;
            let mut alice_vk_len = 0usize;
            // SAFETY: Stack buffers and output slots are valid for this call.
            assert_eq!(
                unsafe {
                    ctai_wasm_sig_keygen(
                        suite_id,
                        5,
                        alice_seed.as_mut_ptr(),
                        &mut alice_vk_ptr,
                        &mut alice_vk_len,
                    )
                },
                CTAI_OK
            );
            // SAFETY: Valid buffer returned by `ctai_wasm_sig_keygen`.
            let alice_vk = unsafe { take_buf(alice_vk_ptr, alice_vk_len) };

            let mut kem_handle = 0u32;
            // SAFETY: Seed pointer and output handle slot are valid.
            let exp_rc = unsafe {
                if use_cached_matrix_a {
                    ctai_wasm_kem_key_expand_cached_matrix_a(
                        suite_id,
                        bob_seed.as_ptr(),
                        5,
                        &mut kem_handle,
                    )
                } else {
                    ctai_wasm_kem_key_expand(suite_id, bob_seed.as_ptr(), 5, &mut kem_handle)
                }
            };
            assert_eq!(exp_rc, CTAI_OK);
            assert_ne!(kem_handle, 0);

            let mut sig_handle = 0u32;
            // SAFETY: Seed pointer and output handle slot are valid.
            assert_eq!(
                unsafe {
                    ctai_wasm_sig_key_prepare(suite_id, alice_seed.as_ptr(), 5, &mut sig_handle)
                },
                CTAI_OK
            );
            assert_ne!(sig_handle, 0);

            // Seal with prepared sig key, open with expanded KEM key
            let pt = b"cached-handle-payload";
            let aad = b"cached-handle-aad";
            let mut env_ptr = 0usize;
            let mut env_len = 0usize;
            // SAFETY: Input slices and output slots are valid.
            assert_eq!(
                unsafe {
                    ctai_wasm_seal_prepared(
                        sig_handle,
                        policy_preset,
                        5,
                        1,
                        bob_ek.as_ptr(),
                        bob_ek.len(),
                        pt.as_ptr(),
                        pt.len(),
                        aad.as_ptr(),
                        aad.len(),
                        &mut env_ptr,
                        &mut env_len,
                    )
                },
                CTAI_OK
            );
            // SAFETY: Valid buffer returned by `ctai_wasm_seal_prepared`.
            let env = unsafe { take_buf(env_ptr, env_len) };

            let mut pt_ptr = 0usize;
            let mut pt_len = 0usize;
            // SAFETY: Input slices and output slots are valid.
            assert_eq!(
                unsafe {
                    ctai_wasm_open_expanded(
                        kem_handle,
                        policy_preset,
                        5,
                        1,
                        alice_vk.as_ptr(),
                        alice_vk.len(),
                        env.as_ptr(),
                        env.len(),
                        aad.as_ptr(),
                        aad.len(),
                        &mut pt_ptr,
                        &mut pt_len,
                    )
                },
                CTAI_OK
            );
            // SAFETY: Valid buffer returned by `ctai_wasm_open_expanded`.
            let opened = unsafe { take_buf(pt_ptr, pt_len) };
            assert_eq!(opened, pt);

            // Multi-recipient open with expanded KEM key
            let packed = pack_eks(&[&bob_ek]);
            let mut menv_ptr = 0usize;
            let mut menv_len = 0usize;
            // SAFETY: Input slices and output slots are valid.
            assert_eq!(
                unsafe {
                    ctai_wasm_multi_seal(
                        suite_id,
                        policy_preset,
                        5,
                        1,
                        packed.as_ptr(),
                        packed.len(),
                        1,
                        alice_seed.as_ptr(),
                        5,
                        pt.as_ptr(),
                        pt.len(),
                        aad.as_ptr(),
                        aad.len(),
                        &mut menv_ptr,
                        &mut menv_len,
                    )
                },
                CTAI_OK
            );
            // SAFETY: Valid buffer returned by `ctai_wasm_multi_seal`.
            let menv = unsafe { take_buf(menv_ptr, menv_len) };

            let mut mpt_ptr = 0usize;
            let mut mpt_len = 0usize;
            // SAFETY: Input slices and output slots are valid.
            assert_eq!(
                unsafe {
                    ctai_wasm_multi_open_expanded(
                        kem_handle,
                        policy_preset,
                        5,
                        1,
                        alice_vk.as_ptr(),
                        alice_vk.len(),
                        menv.as_ptr(),
                        menv.len(),
                        aad.as_ptr(),
                        aad.len(),
                        &mut mpt_ptr,
                        &mut mpt_len,
                    )
                },
                CTAI_OK
            );
            // SAFETY: Valid buffer returned by `ctai_wasm_multi_open_expanded`.
            let mopened = unsafe { take_buf(mpt_ptr, mpt_len) };
            assert_eq!(mopened, pt);

            // Sign (attached + detached) with prepared sig key and verify
            for detached in [0u8, 1u8] {
                let mut senv_ptr = 0usize;
                let mut senv_len = 0usize;
                // SAFETY: Input slices and output slots are valid.
                assert_eq!(
                    unsafe {
                        ctai_wasm_sign_prepared(
                            sig_handle,
                            policy_preset,
                            5,
                            0,
                            pt.as_ptr(),
                            pt.len(),
                            aad.as_ptr(),
                            aad.len(),
                            detached,
                            &mut senv_ptr,
                            &mut senv_len,
                        )
                    },
                    CTAI_OK
                );
                // SAFETY: Valid buffer returned by `ctai_wasm_sign_prepared`.
                let senv = unsafe { take_buf(senv_ptr, senv_len) };

                let mut v_ptr = 0usize;
                let mut v_len = 0usize;
                let (det_ptr, det_len) = if detached != 0 {
                    (pt.as_ptr(), pt.len())
                } else {
                    (core::ptr::null(), 0)
                };
                // SAFETY: Input slices and output slots are valid.
                assert_eq!(
                    unsafe {
                        ctai_wasm_verify(
                            suite_id,
                            policy_preset,
                            5,
                            alice_vk.as_ptr(),
                            alice_vk.len(),
                            senv.as_ptr(),
                            senv.len(),
                            det_ptr,
                            det_len,
                            detached,
                            aad.as_ptr(),
                            aad.len(),
                            &mut v_ptr,
                            &mut v_len,
                        )
                    },
                    CTAI_OK
                );
                // SAFETY: Valid buffer returned by `ctai_wasm_verify`.
                let verified = unsafe { take_buf(v_ptr, v_len) };
                if detached == 0 {
                    assert_eq!(verified, pt);
                } else {
                    assert!(verified.is_empty());
                }
            }

            // Free handles (idempotent) and verify stale handles fail closed
            ctai_wasm_kem_key_free(kem_handle);
            ctai_wasm_kem_key_free(kem_handle);
            ctai_wasm_sig_key_free(sig_handle);
            ctai_wasm_sig_key_free(sig_handle);

            pt_ptr = 0x1111;
            pt_len = 0x2222;
            // SAFETY: Output slots are valid; `kem_handle` is freed.
            assert_eq!(
                unsafe {
                    ctai_wasm_open_expanded(
                        kem_handle,
                        policy_preset,
                        5,
                        1,
                        alice_vk.as_ptr(),
                        alice_vk.len(),
                        env.as_ptr(),
                        env.len(),
                        aad.as_ptr(),
                        aad.len(),
                        &mut pt_ptr,
                        &mut pt_len,
                    )
                },
                CTAI_ERR_INVALID_ARGUMENT
            );
            assert_eq!((pt_ptr, pt_len), (0, 0));

            env_ptr = 0x3333;
            env_len = 0x4444;
            // SAFETY: Output slots are valid; `sig_handle` is freed.
            assert_eq!(
                unsafe {
                    ctai_wasm_seal_prepared(
                        sig_handle,
                        policy_preset,
                        5,
                        1,
                        bob_ek.as_ptr(),
                        bob_ek.len(),
                        pt.as_ptr(),
                        pt.len(),
                        aad.as_ptr(),
                        aad.len(),
                        &mut env_ptr,
                        &mut env_len,
                    )
                },
                CTAI_ERR_INVALID_ARGUMENT
            );
            assert_eq!((env_ptr, env_len), (0, 0));
        }

        // Invalid suite clears handle slot
        let seed = [0u8; 64];
        let mut h = 99u32;
        // SAFETY: Seed pointer and handle slot are valid.
        assert_eq!(
            unsafe { ctai_wasm_kem_key_expand(0x9999, seed.as_ptr(), 1, &mut h) },
            CTAI_ERR_INVALID_ARGUMENT
        );
        assert_eq!(h, 0);
        h = 77u32;
        // SAFETY: Seed pointer and handle slot are valid.
        assert_eq!(
            unsafe { ctai_wasm_sig_key_prepare(0x9999, seed.as_ptr(), 1, &mut h) },
            CTAI_ERR_INVALID_ARGUMENT
        );
        assert_eq!(h, 0);
    }

    #[test]
    #[allow(unsafe_code)]
    fn wasm_stream_opener_new_expanded_survives_early_kem_key_free() {
        let suite = 0x0201u16;
        let policy = 2u32;
        let aad = b"stream-expanded-aad";

        let mut seed = [0u8; 64];
        let mut ek_ptr = 0usize;
        let mut ek_len = 0usize;
        // SAFETY: Stack buffers and output slots are valid.
        assert_eq!(
            unsafe { ctai_wasm_kem_keygen(suite, 3, seed.as_mut_ptr(), &mut ek_ptr, &mut ek_len) },
            CTAI_OK
        );
        // SAFETY: Valid buffer returned by `ctai_wasm_kem_keygen`.
        let ek = unsafe { take_buf(ek_ptr, ek_len) };

        let mut kem_handle = 0u32;
        // SAFETY: Seed pointer and handle slot are valid.
        assert_eq!(
            unsafe { ctai_wasm_kem_key_expand(suite, seed.as_ptr(), 3, &mut kem_handle) },
            CTAI_OK
        );
        assert_ne!(kem_handle, 0);

        // Policy rejects req_sig != 0 on stream opener
        let mut bad_handle = 99u32;
        // SAFETY: AAD slice and handle slot are valid.
        assert_eq!(
            unsafe {
                ctai_wasm_stream_opener_new_expanded(
                    kem_handle,
                    policy,
                    3,
                    1,
                    aad.as_ptr(),
                    aad.len(),
                    &mut bad_handle,
                )
            },
            CTAI_ERR_POLICY_VIOLATION
        );
        assert_eq!(bad_handle, 0);

        // Create sealer and produce 2 chunks
        let mut st_status = -99i32;
        // SAFETY: Input slices and status slot are valid.
        let sealer = unsafe {
            ctai_wasm_stream_sealer_new(
                suite,
                policy,
                3,
                0,
                ek.as_ptr(),
                ek.len(),
                aad.as_ptr(),
                aad.len(),
                &mut st_status,
            )
        };
        assert_ne!(sealer, 0);
        assert_eq!(st_status, CTAI_OK);

        let mut c0_ptr = 0usize;
        let mut c0_len = 0usize;
        // SAFETY: Input slice and output slots are valid.
        assert_eq!(
            unsafe {
                ctai_wasm_stream_sealer_seal_chunk(
                    sealer,
                    b"chunk-zero-".as_ptr(),
                    11,
                    0,
                    &mut c0_ptr,
                    &mut c0_len,
                )
            },
            CTAI_OK
        );
        // SAFETY: Valid buffer returned by `ctai_wasm_stream_sealer_seal_chunk`.
        let c0 = unsafe { take_buf(c0_ptr, c0_len) };

        let mut c1_ptr = 0usize;
        let mut c1_len = 0usize;
        // SAFETY: Input slice and output slots are valid.
        assert_eq!(
            unsafe {
                ctai_wasm_stream_sealer_seal_chunk(
                    sealer,
                    b"chunk-one".as_ptr(),
                    9,
                    1,
                    &mut c1_ptr,
                    &mut c1_len,
                )
            },
            CTAI_OK
        );
        // SAFETY: Valid buffer returned by `ctai_wasm_stream_sealer_seal_chunk`.
        let c1 = unsafe { take_buf(c1_ptr, c1_len) };
        ctai_wasm_stream_sealer_free(sealer);

        // Create expanded stream opener and IMMEDIATELY free kem_handle BEFORE chunk 0!
        let mut opener = 0u32;
        // SAFETY: AAD slice and output handle slot are valid.
        assert_eq!(
            unsafe {
                ctai_wasm_stream_opener_new_expanded(
                    kem_handle,
                    policy,
                    3,
                    0,
                    aad.as_ptr(),
                    aad.len(),
                    &mut opener,
                )
            },
            CTAI_OK
        );
        assert_ne!(opener, 0);
        ctai_wasm_kem_key_free(kem_handle);

        // Now open chunk 0 and chunk 1 safely despite `kem_handle` already being freed
        let mut p0_ptr = 0usize;
        let mut p0_len = 0usize;
        // SAFETY: Input slice and output slots are valid.
        assert_eq!(
            unsafe {
                ctai_wasm_stream_opener_open_chunk(
                    opener,
                    c0.as_ptr(),
                    c0.len(),
                    &mut p0_ptr,
                    &mut p0_len,
                )
            },
            CTAI_OK
        );
        // SAFETY: Valid buffer returned by `ctai_wasm_stream_opener_open_chunk`.
        let p0 = unsafe { take_buf(p0_ptr, p0_len) };
        assert_eq!(p0, b"chunk-zero-");

        let mut p1_ptr = 0usize;
        let mut p1_len = 0usize;
        // SAFETY: Input slice and output slots are valid.
        assert_eq!(
            unsafe {
                ctai_wasm_stream_opener_open_chunk(
                    opener,
                    c1.as_ptr(),
                    c1.len(),
                    &mut p1_ptr,
                    &mut p1_len,
                )
            },
            CTAI_OK
        );
        // SAFETY: Valid buffer returned by `ctai_wasm_stream_opener_open_chunk`.
        let p1 = unsafe { take_buf(p1_ptr, p1_len) };
        assert_eq!(p1, b"chunk-one");
        assert_eq!(ctai_wasm_stream_opener_finish(opener), CTAI_OK);
        ctai_wasm_stream_opener_free(opener);
    }

    #[test]
    #[allow(unsafe_code)]
    fn wasm_scratch_buffer_and_streaming_into_with_buffer_too_small() {
        assert_eq!(ctai_wasm_scratch_len(), 65_536);
        let scratch_ptr = ctai_wasm_scratch_ptr();
        assert!(!scratch_ptr.is_null());
        assert_eq!(ctai_wasm_scratch_ptr(), scratch_ptr);

        // Write sentinel bytes and verify `ctai_wasm_scratch_zeroize` wipes all 64 KiB
        // SAFETY: `scratch_ptr` points to a valid 65,536-byte thread-local buffer.
        unsafe {
            core::slice::from_raw_parts_mut(scratch_ptr, 65_536).fill(0xA5);
        }
        ctai_wasm_scratch_zeroize();
        // SAFETY: `scratch_ptr` points to a valid 65,536-byte thread-local buffer.
        let all_zero = unsafe {
            core::slice::from_raw_parts(scratch_ptr, 65_536)
                .iter()
                .all(|&b| b == 0)
        };
        assert!(all_zero);

        // Set up sealer & opener for caller-buffer `_into` tests
        let suite = 0x0201u16;
        let policy = 2u32;
        let aad = b"into-aad";

        let mut seed = [0u8; 64];
        let mut ek_ptr = 0usize;
        let mut ek_len = 0usize;
        // SAFETY: Stack buffers and output slots are valid.
        assert_eq!(
            unsafe { ctai_wasm_kem_keygen(suite, 1, seed.as_mut_ptr(), &mut ek_ptr, &mut ek_len) },
            CTAI_OK
        );
        // SAFETY: Valid buffer returned by `ctai_wasm_kem_keygen`.
        let ek = unsafe { take_buf(ek_ptr, ek_len) };

        let mut st_status = -99i32;
        // SAFETY: Input slices and status slot are valid.
        let sealer = unsafe {
            ctai_wasm_stream_sealer_new(
                suite,
                policy,
                1,
                0,
                ek.as_ptr(),
                ek.len(),
                aad.as_ptr(),
                aad.len(),
                &mut st_status,
            )
        };
        assert_ne!(sealer, 0);
        assert_eq!(st_status, CTAI_OK);

        // Undersized buffer returns CTAI_ERR_BUFFER_TOO_SMALL (-12) with exact needed len and
        // leaves sealer state unadvanced.
        let msg0 = b"first-into-chunk";
        let mut small = [0u8; 8];
        let mut out_len = 0usize;
        // SAFETY: Input and output buffers are disjoint and valid.
        let rc_small = unsafe {
            ctai_wasm_stream_sealer_seal_chunk_into(
                sealer,
                msg0.as_ptr(),
                msg0.len(),
                0,
                small.as_mut_ptr(),
                small.len(),
                &mut out_len,
            )
        };
        assert_eq!(rc_small, CTAI_ERR_BUFFER_TOO_SMALL);
        assert!(out_len > small.len());
        let needed_c0 = out_len;

        // Overlapping input/output rejected safely without clobbering out_len_slot
        let mut overlap = [0xA5u8; 2048];
        let mut ov_len = 999usize;
        // SAFETY: Intentionally overlapping pointers within `overlap`; validated before slice creation.
        let rc_ov = unsafe {
            ctai_wasm_stream_sealer_seal_chunk_into(
                sealer,
                overlap.as_ptr(),
                16,
                0,
                overlap.as_mut_ptr(),
                2048,
                &mut ov_len,
            )
        };
        assert_eq!(rc_ov, CTAI_ERR_INVALID_ARGUMENT);
        assert_eq!(ov_len, 999);
        assert!(overlap.iter().all(|&b| b == 0xA5));

        // Overlapping input and out_len_slot must NOT clobber caller input bytes
        let mut in_overlap_len = [0xC3u8; 64];
        let mut sep_out = [0x5Au8; 2048];
        // SAFETY: `out_len_slot` intentionally aliases `in_overlap_len`; disjointness runs before writes.
        let rc_in_len_ov = unsafe {
            ctai_wasm_stream_sealer_seal_chunk_into(
                sealer,
                in_overlap_len.as_ptr(),
                in_overlap_len.len(),
                0,
                sep_out.as_mut_ptr(),
                sep_out.len(),
                in_overlap_len.as_mut_ptr().cast::<usize>(),
            )
        };
        assert_eq!(rc_in_len_ov, CTAI_ERR_INVALID_ARGUMENT);
        assert!(in_overlap_len.iter().all(|&b| b == 0xC3));
        assert!(sep_out.iter().all(|&b| b == 0x5A));

        // Overlapping output and out_len_slot must NOT clobber output buffer bytes
        // SAFETY: `out_len_slot` intentionally aliases `sep_out`; disjointness runs before writes.
        let rc_out_len_ov = unsafe {
            ctai_wasm_stream_sealer_seal_chunk_into(
                sealer,
                in_overlap_len.as_ptr(),
                in_overlap_len.len(),
                0,
                sep_out.as_mut_ptr(),
                sep_out.len(),
                sep_out.as_mut_ptr().cast::<usize>(),
            )
        };
        assert_eq!(rc_out_len_ov, CTAI_ERR_INVALID_ARGUMENT);
        assert!(sep_out.iter().all(|&b| b == 0x5A));

        // Retry sealing chunk 0 directly inside disjoint slices of the 64 KiB scratch buffer
        // Layout: [0..8] len_slot, [8..8+in] input, [8+in..65536] output
        let len_slot = scratch_ptr as *mut usize;
        // SAFETY: Offsets lie within the 65,536-byte scratch buffer and are mutually disjoint.
        let (in_ptr, out_ptr, out_cap) = unsafe {
            let in_p = scratch_ptr.add(8);
            core::slice::from_raw_parts_mut(in_p, msg0.len()).copy_from_slice(msg0);
            let out_p = scratch_ptr.add(8 + msg0.len());
            (in_p as *const u8, out_p, 65_536 - 8 - msg0.len())
        };
        // SAFETY: All three regions inside `scratch_ptr` are non-overlapping and valid.
        let rc_c0 = unsafe {
            ctai_wasm_stream_sealer_seal_chunk_into(
                sealer,
                in_ptr,
                msg0.len(),
                0,
                out_ptr,
                out_cap,
                len_slot,
            )
        };
        assert_eq!(rc_c0, CTAI_OK);
        // SAFETY: `len_slot` and `out_ptr[..written]` are initialized inside `scratch_ptr`.
        let c0 = unsafe {
            let written = core::ptr::read_unaligned(len_slot);
            assert_eq!(written, needed_c0);
            core::slice::from_raw_parts(out_ptr, written).to_vec()
        };
        ctai_wasm_scratch_zeroize();

        // Seal final chunk 1 via `_into`
        let msg1 = b"final-into-chunk";
        let mut c1_buf = vec![0u8; 512];
        let mut c1_len = 0usize;
        // SAFETY: Disjoint valid buffers.
        assert_eq!(
            unsafe {
                ctai_wasm_stream_sealer_seal_chunk_into(
                    sealer,
                    msg1.as_ptr(),
                    msg1.len(),
                    1,
                    c1_buf.as_mut_ptr(),
                    c1_buf.len(),
                    &mut c1_len,
                )
            },
            CTAI_OK
        );
        c1_buf.truncate(c1_len);
        ctai_wasm_stream_sealer_free(sealer);

        // Open chunk 0 and chunk 1 via `ctai_wasm_stream_opener_open_chunk_into`, testing BUFFER_TOO_SMALL first
        // SAFETY: Seed pointer, AAD slice, and status slot are valid.
        let opener = unsafe {
            ctai_wasm_stream_opener_new(
                suite,
                policy,
                1,
                0,
                seed.as_ptr(),
                1,
                aad.as_ptr(),
                aad.len(),
                &mut st_status,
            )
        };
        assert_ne!(opener, 0);
        assert_eq!(st_status, CTAI_OK);

        let mut tiny = [0u8; 4];
        let mut open_len = 0usize;
        // SAFETY: Disjoint valid buffers.
        let rc_open_small = unsafe {
            ctai_wasm_stream_opener_open_chunk_into(
                opener,
                c0.as_ptr(),
                c0.len(),
                tiny.as_mut_ptr(),
                tiny.len(),
                &mut open_len,
            )
        };
        assert_eq!(rc_open_small, CTAI_ERR_BUFFER_TOO_SMALL);
        assert_eq!(open_len, msg0.len());

        // Overlapping chunk input and out_len_slot on opener_open_chunk_into must NOT clobber chunk bytes
        let mut c0_copy = c0.clone();
        let mut open_sep_out = [0x7Eu8; 128];
        // SAFETY: `out_len_slot` intentionally aliases `c0_copy`; disjointness runs before writes.
        let rc_open_in_ov = unsafe {
            ctai_wasm_stream_opener_open_chunk_into(
                opener,
                c0_copy.as_ptr(),
                c0_copy.len(),
                open_sep_out.as_mut_ptr(),
                open_sep_out.len(),
                c0_copy.as_mut_ptr().cast::<usize>(),
            )
        };
        assert_eq!(rc_open_in_ov, CTAI_ERR_INVALID_ARGUMENT);
        assert_eq!(c0_copy, c0);
        assert!(open_sep_out.iter().all(|&b| b == 0x7E));

        // Overlapping output and out_len_slot on opener_open_chunk_into must NOT clobber output bytes
        // SAFETY: `out_len_slot` intentionally aliases `open_sep_out`; disjointness runs before writes.
        let rc_open_out_ov = unsafe {
            ctai_wasm_stream_opener_open_chunk_into(
                opener,
                c0_copy.as_ptr(),
                c0_copy.len(),
                open_sep_out.as_mut_ptr(),
                open_sep_out.len(),
                open_sep_out.as_mut_ptr().cast::<usize>(),
            )
        };
        assert_eq!(rc_open_out_ov, CTAI_ERR_INVALID_ARGUMENT);
        assert!(open_sep_out.iter().all(|&b| b == 0x7E));

        // Retry chunk 0 using the 64 KiB scratch buffer
        // SAFETY: Disjoint regions within the 65,536-byte scratch buffer.
        let (o_in_ptr, o_out_ptr, o_out_cap) = unsafe {
            let in_p = scratch_ptr.add(8);
            core::slice::from_raw_parts_mut(in_p, c0.len()).copy_from_slice(&c0);
            let out_p = scratch_ptr.add(8 + c0.len());
            (in_p as *const u8, out_p, 65_536 - 8 - c0.len())
        };
        // SAFETY: Non-overlapping regions in `scratch_ptr`.
        assert_eq!(
            unsafe {
                ctai_wasm_stream_opener_open_chunk_into(
                    opener,
                    o_in_ptr,
                    c0.len(),
                    o_out_ptr,
                    o_out_cap,
                    len_slot,
                )
            },
            CTAI_OK
        );
        // SAFETY: `len_slot` and `o_out_ptr[..written]` are valid inside `scratch_ptr`.
        let pt0 = unsafe {
            let written = core::ptr::read_unaligned(len_slot);
            assert_eq!(written, msg0.len());
            core::slice::from_raw_parts(o_out_ptr, written).to_vec()
        };
        assert_eq!(pt0, msg0);
        ctai_wasm_scratch_zeroize();

        // Open chunk 1 via `_into`
        let mut pt1_buf = [0u8; 64];
        let mut pt1_len = 0usize;
        // SAFETY: Disjoint valid buffers.
        assert_eq!(
            unsafe {
                ctai_wasm_stream_opener_open_chunk_into(
                    opener,
                    c1_buf.as_ptr(),
                    c1_buf.len(),
                    pt1_buf.as_mut_ptr(),
                    pt1_buf.len(),
                    &mut pt1_len,
                )
            },
            CTAI_OK
        );
        assert_eq!(pt1_buf.get(..pt1_len), Some(msg1.as_slice()));
        assert_eq!(ctai_wasm_stream_opener_finish(opener), CTAI_OK);
        ctai_wasm_stream_opener_free(opener);
    }

    #[test]
    fn wasm_deferred_free_queue_handles_reentrant_borrows() {
        let table_cell: RefCell<SlabTable<u32>> = RefCell::new(SlabTable::new());
        let deferred: RefCell<Vec<u32>> = RefCell::new(Vec::new());

        let (h1, h2) = {
            let mut t = table_cell.borrow_mut();
            let a = t.insert(101, CTAI_ERR_STREAM_STATE_VIOLATION).unwrap_or(0);
            let b = t.insert(202, CTAI_ERR_STREAM_STATE_VIOLATION).unwrap_or(0);
            (a, b)
        };
        assert_ne!(h1, 0);
        assert_ne!(h2, 0);

        // While the slab table is mutably borrowed (reentrant host callback), frees are deferred
        {
            let _active_borrow = table_cell.borrow_mut();
            free_or_defer(&table_cell, &deferred, h1);
            free_or_defer(&table_cell, &deferred, h1); // deduplicated
            free_or_defer(&table_cell, &deferred, 0); // zero handle ignored
            flush_deferred_frees(&table_cell, &deferred); // no-op while still borrowed
            assert_eq!(deferred.borrow().as_slice(), &[h1]);
        }

        // Once unborrowed, flush drains the deferred queue and removes h1 while keeping h2 live
        flush_deferred_frees(&table_cell, &deferred);
        assert!(deferred.borrow().is_empty());
        assert!(table_cell.borrow().get(h1).is_none());
        assert_eq!(table_cell.borrow().get(h2), Some(&202));

        // Direct free when unborrowed also drains any pending entries and frees immediately
        {
            let _active_borrow = table_cell.borrow_mut();
            free_or_defer(&table_cell, &deferred, h2);
        }
        assert_eq!(deferred.borrow().as_slice(), &[h2]);
        let h3 = {
            let mut t = table_cell.borrow_mut();
            let drained = drain_deferred_frees(&mut t, &deferred);
            assert_eq!(drained, vec![202]);
            t.insert(303, CTAI_ERR_STREAM_STATE_VIOLATION).unwrap_or(0)
        };
        assert!(deferred.borrow().is_empty());
        assert!(table_cell.borrow().get(h2).is_none());
        assert_eq!(table_cell.borrow().get(h3), Some(&303));
        free_or_defer(&table_cell, &deferred, h3);
        assert!(table_cell.borrow().get(h3).is_none());
    }

    #[test]
    #[allow(unsafe_code)]
    fn wasm_multi_seal_prepared_modes_and_errors() {
        for (suite_id, policy_preset) in [(0x0102u16, 0u32), (0x0112u16, 0u32), (0x0201u16, 2u32)] {
            let mut alice_seed = [0u8; 64];
            let mut alice_ek_ptr = 0usize;
            let mut alice_ek_len = 0usize;
            // SAFETY: Stack buffers and output slots are valid.
            assert_eq!(
                unsafe {
                    ctai_wasm_kem_keygen(
                        suite_id,
                        4,
                        alice_seed.as_mut_ptr(),
                        &mut alice_ek_ptr,
                        &mut alice_ek_len,
                    )
                },
                CTAI_OK
            );
            // SAFETY: Valid buffer returned by `ctai_wasm_kem_keygen`.
            let alice_ek = unsafe { take_buf(alice_ek_ptr, alice_ek_len) };

            let mut bob_seed = [0u8; 64];
            let mut bob_ek_ptr = 0usize;
            let mut bob_ek_len = 0usize;
            // SAFETY: Stack buffers and output slots are valid.
            assert_eq!(
                unsafe {
                    ctai_wasm_kem_keygen(
                        suite_id,
                        4,
                        bob_seed.as_mut_ptr(),
                        &mut bob_ek_ptr,
                        &mut bob_ek_len,
                    )
                },
                CTAI_OK
            );
            // SAFETY: Valid buffer returned by `ctai_wasm_kem_keygen`.
            let bob_ek = unsafe { take_buf(bob_ek_ptr, bob_ek_len) };

            let mut eve_seed = [0u8; 64];
            let mut eve_ek_ptr = 0usize;
            let mut eve_ek_len = 0usize;
            // SAFETY: Stack buffers and output slots are valid.
            assert_eq!(
                unsafe {
                    ctai_wasm_kem_keygen(
                        suite_id,
                        4,
                        eve_seed.as_mut_ptr(),
                        &mut eve_ek_ptr,
                        &mut eve_ek_len,
                    )
                },
                CTAI_OK
            );
            // SAFETY: Valid buffer returned by `ctai_wasm_kem_keygen`.
            let _eve_ek = unsafe { take_buf(eve_ek_ptr, eve_ek_len) };

            let mut sender_seed = [0u8; 64];
            let mut sender_vk_ptr = 0usize;
            let mut sender_vk_len = 0usize;
            // SAFETY: Stack buffers and output slots are valid.
            assert_eq!(
                unsafe {
                    ctai_wasm_sig_keygen(
                        suite_id,
                        4,
                        sender_seed.as_mut_ptr(),
                        &mut sender_vk_ptr,
                        &mut sender_vk_len,
                    )
                },
                CTAI_OK
            );
            // SAFETY: Valid buffer returned by `ctai_wasm_sig_keygen`.
            let sender_vk = unsafe { take_buf(sender_vk_ptr, sender_vk_len) };

            let mut sig_handle = 0u32;
            // SAFETY: Seed pointer and output handle slot are valid.
            assert_eq!(
                unsafe {
                    ctai_wasm_sig_key_prepare(suite_id, sender_seed.as_ptr(), 4, &mut sig_handle)
                },
                CTAI_OK
            );
            assert_ne!(sig_handle, 0);

            let mut bob_kem_handle = 0u32;
            // SAFETY: Seed pointer and output handle slot are valid.
            assert_eq!(
                unsafe {
                    ctai_wasm_kem_key_expand_cached_matrix_a(
                        suite_id,
                        bob_seed.as_ptr(),
                        4,
                        &mut bob_kem_handle,
                    )
                },
                CTAI_OK
            );
            assert_ne!(bob_kem_handle, 0);

            let packed = pack_eks(&[&alice_ek, &bob_ek]);
            let pt = b"prepared-multi-recipient-payload";
            let aad = b"prepared-multi-aad";

            for mode in [0u32, 1u32] {
                let mut env_ptr = 0usize;
                let mut env_len = 0usize;
                // SAFETY: Input slices and output slots are valid.
                assert_eq!(
                    unsafe {
                        ctai_wasm_multi_seal_prepared(
                            sig_handle,
                            policy_preset,
                            4,
                            1,
                            packed.as_ptr(),
                            packed.len(),
                            mode,
                            pt.as_ptr(),
                            pt.len(),
                            aad.as_ptr(),
                            aad.len(),
                            &mut env_ptr,
                            &mut env_len,
                        )
                    },
                    CTAI_OK
                );
                // SAFETY: Valid buffer returned by `ctai_wasm_multi_seal_prepared`.
                let env = unsafe { take_buf(env_ptr, env_len) };

                // Alice opens via seed-based multi_open
                let mut a_pt_ptr = 0usize;
                let mut a_pt_len = 0usize;
                // SAFETY: Input slices and output slots are valid.
                assert_eq!(
                    unsafe {
                        ctai_wasm_multi_open(
                            suite_id,
                            policy_preset,
                            4,
                            1,
                            alice_seed.as_ptr(),
                            4,
                            sender_vk.as_ptr(),
                            sender_vk.len(),
                            env.as_ptr(),
                            env.len(),
                            aad.as_ptr(),
                            aad.len(),
                            &mut a_pt_ptr,
                            &mut a_pt_len,
                        )
                    },
                    CTAI_OK
                );
                // SAFETY: Valid buffer returned by `ctai_wasm_multi_open`.
                let a_pt = unsafe { take_buf(a_pt_ptr, a_pt_len) };
                assert_eq!(a_pt, pt);

                // Bob opens via cached expanded KEM handle
                let mut b_pt_ptr = 0usize;
                let mut b_pt_len = 0usize;
                // SAFETY: Input slices and output slots are valid.
                assert_eq!(
                    unsafe {
                        ctai_wasm_multi_open_expanded(
                            bob_kem_handle,
                            policy_preset,
                            4,
                            1,
                            sender_vk.as_ptr(),
                            sender_vk.len(),
                            env.as_ptr(),
                            env.len(),
                            aad.as_ptr(),
                            aad.len(),
                            &mut b_pt_ptr,
                            &mut b_pt_len,
                        )
                    },
                    CTAI_OK
                );
                // SAFETY: Valid buffer returned by `ctai_wasm_multi_open_expanded`.
                let b_pt = unsafe { take_buf(b_pt_ptr, b_pt_len) };
                assert_eq!(b_pt, pt);

                // Outsider Eve fails uniformly with authentication error
                let mut e_pt_ptr = 0x1111usize;
                let mut e_pt_len = 0x2222usize;
                // SAFETY: Input slices and output slots are valid.
                assert_eq!(
                    unsafe {
                        ctai_wasm_multi_open(
                            suite_id,
                            policy_preset,
                            4,
                            1,
                            eve_seed.as_ptr(),
                            4,
                            sender_vk.as_ptr(),
                            sender_vk.len(),
                            env.as_ptr(),
                            env.len(),
                            aad.as_ptr(),
                            aad.len(),
                            &mut e_pt_ptr,
                            &mut e_pt_len,
                        )
                    },
                    CTAI_ERR_AUTHENTICATION_FAILED
                );
                assert_eq!((e_pt_ptr, e_pt_len), (0, 0));
            }

            ctai_wasm_kem_key_free(bob_kem_handle);
            ctai_wasm_sig_key_free(sig_handle);

            // Freed sig handle must fail closed and clear out slots
            let mut stale_ptr = 0xAAAAusize;
            let mut stale_len = 0xBBBBusize;
            // SAFETY: Input slices and output slots are valid.
            assert_eq!(
                unsafe {
                    ctai_wasm_multi_seal_prepared(
                        sig_handle,
                        policy_preset,
                        4,
                        1,
                        packed.as_ptr(),
                        packed.len(),
                        0,
                        pt.as_ptr(),
                        pt.len(),
                        aad.as_ptr(),
                        aad.len(),
                        &mut stale_ptr,
                        &mut stale_len,
                    )
                },
                CTAI_ERR_INVALID_ARGUMENT
            );
            assert_eq!((stale_ptr, stale_len), (0, 0));
        }

        // 0x0301 CNSA-2.0-Strict rejects multi_seal_prepared with POLICY_VIOLATION
        let mut cnsa_kem_seed = [0u8; 64];
        let mut cnsa_ek_ptr = 0usize;
        let mut cnsa_ek_len = 0usize;
        // SAFETY: Stack buffers and output slots are valid.
        assert_eq!(
            unsafe {
                ctai_wasm_kem_keygen(
                    0x0301,
                    1,
                    cnsa_kem_seed.as_mut_ptr(),
                    &mut cnsa_ek_ptr,
                    &mut cnsa_ek_len,
                )
            },
            CTAI_OK
        );
        // SAFETY: Valid buffer returned by `ctai_wasm_kem_keygen`.
        let cnsa_ek = unsafe { take_buf(cnsa_ek_ptr, cnsa_ek_len) };

        let mut cnsa_sig_seed = [0u8; 64];
        let mut cnsa_vk_ptr = 0usize;
        let mut cnsa_vk_len = 0usize;
        // SAFETY: Stack buffers and output slots are valid.
        assert_eq!(
            unsafe {
                ctai_wasm_sig_keygen(
                    0x0301,
                    1,
                    cnsa_sig_seed.as_mut_ptr(),
                    &mut cnsa_vk_ptr,
                    &mut cnsa_vk_len,
                )
            },
            CTAI_OK
        );
        // SAFETY: Valid buffer returned by `ctai_wasm_sig_keygen`.
        let _cnsa_vk = unsafe { take_buf(cnsa_vk_ptr, cnsa_vk_len) };

        let mut cnsa_sig_handle = 0u32;
        // SAFETY: Seed pointer and output handle slot are valid.
        assert_eq!(
            unsafe {
                ctai_wasm_sig_key_prepare(0x0301, cnsa_sig_seed.as_ptr(), 1, &mut cnsa_sig_handle)
            },
            CTAI_OK
        );

        let cnsa_packed = pack_eks(&[&cnsa_ek]);
        let mut out_ptr = 0x5555usize;
        let mut out_len = 0x6666usize;
        // SAFETY: Input slices and output slots are valid.
        assert_eq!(
            unsafe {
                ctai_wasm_multi_seal_prepared(
                    cnsa_sig_handle,
                    3,
                    1,
                    1,
                    cnsa_packed.as_ptr(),
                    cnsa_packed.len(),
                    0,
                    b"blocked".as_ptr(),
                    7,
                    core::ptr::null(),
                    0,
                    &mut out_ptr,
                    &mut out_len,
                )
            },
            CTAI_ERR_POLICY_VIOLATION
        );
        assert_eq!((out_ptr, out_len), (0, 0));
        ctai_wasm_sig_key_free(cnsa_sig_handle);
    }

    #[test]
    #[allow(unsafe_code)]
    fn wasm_turbo_and_hft_suites_policy_and_cached_matrix_a() {
        for (suite_id, accepted_policy) in [(0x0112u16, 0u32), (0x0113u16, 0u32), (0x0114u16, 5u32)]
        {
            let mut bob_seed = [0u8; 64];
            let mut bob_ek_ptr = 0usize;
            let mut bob_ek_len = 0usize;
            // SAFETY: Stack buffers and output slots are valid.
            assert_eq!(
                unsafe {
                    ctai_wasm_kem_keygen(
                        suite_id,
                        2,
                        bob_seed.as_mut_ptr(),
                        &mut bob_ek_ptr,
                        &mut bob_ek_len,
                    )
                },
                CTAI_OK
            );
            // SAFETY: Valid buffer returned by `ctai_wasm_kem_keygen`.
            let bob_ek = unsafe { take_buf(bob_ek_ptr, bob_ek_len) };

            let mut alice_seed = [0u8; 64];
            let mut alice_vk_ptr = 0usize;
            let mut alice_vk_len = 0usize;
            // SAFETY: Stack buffers and output slots are valid.
            assert_eq!(
                unsafe {
                    ctai_wasm_sig_keygen(
                        suite_id,
                        2,
                        alice_seed.as_mut_ptr(),
                        &mut alice_vk_ptr,
                        &mut alice_vk_len,
                    )
                },
                CTAI_OK
            );
            // SAFETY: Valid buffer returned by `ctai_wasm_sig_keygen`.
            let alice_vk = unsafe { take_buf(alice_vk_ptr, alice_vk_len) };

            let pt = b"turbo-hft-payload";
            let aad = b"turbo-hft-aad";

            // Policy 0 (SOVEREIGN_MAX) must reject 0x0114 (non-MRAE) on seal and stream init
            if suite_id == 0x0114 {
                let mut rej_ptr = 0x1234usize;
                let mut rej_len = 0x5678usize;
                // SAFETY: Input slices and output slots are valid.
                assert_eq!(
                    unsafe {
                        ctai_wasm_seal(
                            0x0114,
                            0,
                            2,
                            0,
                            bob_ek.as_ptr(),
                            bob_ek.len(),
                            core::ptr::null(),
                            2,
                            pt.as_ptr(),
                            pt.len(),
                            aad.as_ptr(),
                            aad.len(),
                            &mut rej_ptr,
                            &mut rej_len,
                        )
                    },
                    CTAI_ERR_POLICY_VIOLATION
                );
                assert_eq!((rej_ptr, rej_len), (0, 0));

                let mut st_status = CTAI_OK;
                // SAFETY: Input slices and status slot are valid.
                let bad_sealer = unsafe {
                    ctai_wasm_stream_sealer_new(
                        0x0114,
                        0,
                        2,
                        0,
                        bob_ek.as_ptr(),
                        bob_ek.len(),
                        aad.as_ptr(),
                        aad.len(),
                        &mut st_status,
                    )
                };
                assert_eq!(bad_sealer, 0);
                assert_eq!(st_status, CTAI_ERR_POLICY_VIOLATION);
            }

            // Expand with cached FrodoKEM-1344 Matrix A and prepare signing key
            let mut kem_handle = 0u32;
            // SAFETY: Seed pointer and output handle slot are valid.
            assert_eq!(
                unsafe {
                    ctai_wasm_kem_key_expand_cached_matrix_a(
                        suite_id,
                        bob_seed.as_ptr(),
                        2,
                        &mut kem_handle,
                    )
                },
                CTAI_OK
            );
            assert_ne!(kem_handle, 0);

            let mut sig_handle = 0u32;
            // SAFETY: Seed pointer and output handle slot are valid.
            assert_eq!(
                unsafe {
                    ctai_wasm_sig_key_prepare(suite_id, alice_seed.as_ptr(), 2, &mut sig_handle)
                },
                CTAI_OK
            );
            assert_ne!(sig_handle, 0);

            // SingleRecip StE roundtrip via prepared sig key + cached Matrix A expanded KEM key
            let mut env_ptr = 0usize;
            let mut env_len = 0usize;
            // SAFETY: Input slices and output slots are valid.
            assert_eq!(
                unsafe {
                    ctai_wasm_seal_prepared(
                        sig_handle,
                        accepted_policy,
                        2,
                        1,
                        bob_ek.as_ptr(),
                        bob_ek.len(),
                        pt.as_ptr(),
                        pt.len(),
                        aad.as_ptr(),
                        aad.len(),
                        &mut env_ptr,
                        &mut env_len,
                    )
                },
                CTAI_OK
            );
            // SAFETY: Valid buffer returned by `ctai_wasm_seal_prepared`.
            let env = unsafe { take_buf(env_ptr, env_len) };

            let mut open_ptr = 0usize;
            let mut open_len = 0usize;
            // SAFETY: Input slices and output slots are valid.
            assert_eq!(
                unsafe {
                    ctai_wasm_open_expanded(
                        kem_handle,
                        accepted_policy,
                        2,
                        1,
                        alice_vk.as_ptr(),
                        alice_vk.len(),
                        env.as_ptr(),
                        env.len(),
                        aad.as_ptr(),
                        aad.len(),
                        &mut open_ptr,
                        &mut open_len,
                    )
                },
                CTAI_OK
            );
            // SAFETY: Valid buffer returned by `ctai_wasm_open_expanded`.
            let opened = unsafe { take_buf(open_ptr, open_len) };
            assert_eq!(opened, pt);

            // Policy 0 must also reject opening a 0x0114 envelope
            if suite_id == 0x0114 {
                let mut bad_ptr = 0x1111usize;
                let mut bad_len = 0x2222usize;
                // SAFETY: Input slices and output slots are valid.
                assert_eq!(
                    unsafe {
                        ctai_wasm_open_expanded(
                            kem_handle,
                            0,
                            2,
                            1,
                            alice_vk.as_ptr(),
                            alice_vk.len(),
                            env.as_ptr(),
                            env.len(),
                            aad.as_ptr(),
                            aad.len(),
                            &mut bad_ptr,
                            &mut bad_len,
                        )
                    },
                    CTAI_ERR_POLICY_VIOLATION
                );
                assert_eq!((bad_ptr, bad_len), (0, 0));
            }

            // Streaming roundtrip using cached Matrix A opener handle
            let mut st_status = -99i32;
            // SAFETY: Input slices and status slot are valid.
            let sealer = unsafe {
                ctai_wasm_stream_sealer_new(
                    suite_id,
                    accepted_policy,
                    2,
                    0,
                    bob_ek.as_ptr(),
                    bob_ek.len(),
                    aad.as_ptr(),
                    aad.len(),
                    &mut st_status,
                )
            };
            assert_ne!(sealer, 0);
            assert_eq!(st_status, CTAI_OK);

            let mut c0_ptr = 0usize;
            let mut c0_len = 0usize;
            // SAFETY: Input slice and output slots are valid.
            assert_eq!(
                unsafe {
                    ctai_wasm_stream_sealer_seal_chunk(
                        sealer,
                        pt.as_ptr(),
                        pt.len(),
                        1,
                        &mut c0_ptr,
                        &mut c0_len,
                    )
                },
                CTAI_OK
            );
            // SAFETY: Valid buffer returned by `ctai_wasm_stream_sealer_seal_chunk`.
            let c0 = unsafe { take_buf(c0_ptr, c0_len) };
            ctai_wasm_stream_sealer_free(sealer);

            let mut opener = 0u32;
            // SAFETY: Input slice and handle slot are valid.
            assert_eq!(
                unsafe {
                    ctai_wasm_stream_opener_new_expanded(
                        kem_handle,
                        accepted_policy,
                        2,
                        0,
                        aad.as_ptr(),
                        aad.len(),
                        &mut opener,
                    )
                },
                CTAI_OK
            );
            assert_ne!(opener, 0);

            let mut p0_ptr = 0usize;
            let mut p0_len = 0usize;
            // SAFETY: Input slice and output slots are valid.
            assert_eq!(
                unsafe {
                    ctai_wasm_stream_opener_open_chunk(
                        opener,
                        c0.as_ptr(),
                        c0.len(),
                        &mut p0_ptr,
                        &mut p0_len,
                    )
                },
                CTAI_OK
            );
            // SAFETY: Valid buffer returned by `ctai_wasm_stream_opener_open_chunk`.
            let p0 = unsafe { take_buf(p0_ptr, p0_len) };
            assert_eq!(p0, pt);
            assert_eq!(ctai_wasm_stream_opener_finish(opener), CTAI_OK);
            ctai_wasm_stream_opener_free(opener);

            ctai_wasm_kem_key_free(kem_handle);
            ctai_wasm_sig_key_free(sig_handle);
        }
    }

    fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}

    #[test]
    fn wasm_session_and_merkle_handles_implement_zeroize_on_drop() {
        assert_zeroize_on_drop::<SessionPendingEntry>();
        assert_zeroize_on_drop::<SessionChannelEntry>();
        assert_zeroize_on_drop::<SessionPendingRekeyEntry>();
        assert_zeroize_on_drop::<MerkleBatchState>();
    }

    #[test]
    #[allow(unsafe_code)]
    fn wasm_session_channel_lifecycle_overlap_buffer_too_small_rekey_and_errors() {
        for (suite_id, policy_preset) in [(0x0102u16, 0u32), (0x0114u16, 5u32), (0x0201u16, 2u32)] {
            let mut resp_seed = [0u8; 64];
            let mut resp_ek_ptr = 0usize;
            let mut resp_ek_len = 0usize;
            // SAFETY: Stack buffers and output slots are valid.
            assert_eq!(
                unsafe {
                    ctai_wasm_kem_keygen(
                        suite_id,
                        3,
                        resp_seed.as_mut_ptr(),
                        &mut resp_ek_ptr,
                        &mut resp_ek_len,
                    )
                },
                CTAI_OK
            );
            // SAFETY: Valid buffer returned by `ctai_wasm_kem_keygen`.
            let resp_ek = unsafe { take_buf(resp_ek_ptr, resp_ek_len) };

            let mut resp_dk_handle = 0u32;
            // SAFETY: Seed pointer and handle slot are valid.
            assert_eq!(
                unsafe {
                    ctai_wasm_kem_key_expand_cached_matrix_a(
                        suite_id,
                        resp_seed.as_ptr(),
                        3,
                        &mut resp_dk_handle,
                    )
                },
                CTAI_OK
            );
            assert_ne!(resp_dk_handle, 0);

            let aad = b"session-aad-v3";

            // req_sig = 1 fails closed with POLICY_VIOLATION
            let mut bad_pending = 99u32;
            let mut bad_ptr = 99usize;
            let mut bad_len = 99usize;
            // SAFETY: Valid pointers and output slots.
            assert_eq!(
                unsafe {
                    ctai_wasm_session_initiate(
                        suite_id,
                        policy_preset,
                        3,
                        1,
                        resp_ek.as_ptr(),
                        resp_ek.len(),
                        aad.as_ptr(),
                        aad.len(),
                        &mut bad_pending,
                        &mut bad_ptr,
                        &mut bad_len,
                    )
                },
                CTAI_ERR_POLICY_VIOLATION
            );
            assert_eq!((bad_pending, bad_ptr, bad_len), (0, 0, 0));

            // Flight 1: initiate
            let mut pending_h = 0u32;
            let mut ch_ptr = 0usize;
            let mut ch_len = 0usize;
            // SAFETY: Valid slices and output slots.
            assert_eq!(
                unsafe {
                    ctai_wasm_session_initiate(
                        suite_id,
                        policy_preset,
                        3,
                        0,
                        resp_ek.as_ptr(),
                        resp_ek.len(),
                        aad.as_ptr(),
                        aad.len(),
                        &mut pending_h,
                        &mut ch_ptr,
                        &mut ch_len,
                    )
                },
                CTAI_OK
            );
            assert_ne!(pending_h, 0);
            // SAFETY: Valid buffer returned by `ctai_wasm_session_initiate`.
            let client_hello = unsafe { take_buf(ch_ptr, ch_len) };

            // Suite mismatch on accept_expanded must fail cleanly with INVALID_ARGUMENT
            let wrong_suite = if suite_id == 0x0201 { 0x0102 } else { 0x0201 };
            let mut bad_ch = 77u32;
            let mut bad_sh_ptr = 77usize;
            let mut bad_sh_len = 77usize;
            // SAFETY: Valid slices and output slots.
            assert_eq!(
                unsafe {
                    ctai_wasm_session_accept_expanded(
                        wrong_suite,
                        policy_preset,
                        3,
                        0,
                        resp_dk_handle,
                        client_hello.as_ptr(),
                        client_hello.len(),
                        aad.as_ptr(),
                        aad.len(),
                        &mut bad_ch,
                        &mut bad_sh_ptr,
                        &mut bad_sh_len,
                    )
                },
                CTAI_ERR_INVALID_ARGUMENT
            );
            assert_eq!((bad_ch, bad_sh_ptr, bad_sh_len), (0, 0, 0));

            // Flight 2: accept_expanded
            let mut resp_ch = 0u32;
            let mut sh_ptr = 0usize;
            let mut sh_len = 0usize;
            // SAFETY: Valid slices and output slots.
            assert_eq!(
                unsafe {
                    ctai_wasm_session_accept_expanded(
                        suite_id,
                        policy_preset,
                        3,
                        0,
                        resp_dk_handle,
                        client_hello.as_ptr(),
                        client_hello.len(),
                        aad.as_ptr(),
                        aad.len(),
                        &mut resp_ch,
                        &mut sh_ptr,
                        &mut sh_len,
                    )
                },
                CTAI_OK
            );
            assert_ne!(resp_ch, 0);
            // SAFETY: Valid buffer returned by `ctai_wasm_session_accept_expanded`.
            let server_hello = unsafe { take_buf(sh_ptr, sh_len) };
            assert_eq!(server_hello.len(), SESSION_SERVER_FINISH_BYTES);

            // Malformed server_hello must leave pending_h intact for subsequent valid finish
            let mut init_ch = 99u32;
            // SAFETY: Valid slices and output slot.
            assert_eq!(
                unsafe {
                    ctai_wasm_session_finish_initiator(
                        pending_h,
                        b"short".as_ptr(),
                        5,
                        &mut init_ch,
                    )
                },
                CTAI_ERR_MALFORMED_HEADER
            );
            assert_eq!(init_ch, 0);

            // Finish initiator consumes pending_h on CTAI_OK
            // SAFETY: Valid slices and output slot.
            assert_eq!(
                unsafe {
                    ctai_wasm_session_finish_initiator(
                        pending_h,
                        server_hello.as_ptr(),
                        server_hello.len(),
                        &mut init_ch,
                    )
                },
                CTAI_OK
            );
            assert_ne!(init_ch, 0);

            // Consumed pending_h cannot be finished again; freeing it is a safe idempotent no-op
            let mut dup_ch = 0u32;
            // SAFETY: Valid slices and output slot.
            assert_eq!(
                unsafe {
                    ctai_wasm_session_finish_initiator(
                        pending_h,
                        server_hello.as_ptr(),
                        server_hello.len(),
                        &mut dup_ch,
                    )
                },
                CTAI_ERR_STREAM_STATE_VIOLATION
            );
            assert_eq!(ctai_wasm_session_pending_free(pending_h), CTAI_OK);

            // Check session_info
            let mut info_suite = 0u32;
            let mut info_epoch = 99u32;
            let mut info_tx = 99u64;
            let mut info_rx = 99u64;
            // SAFETY: Valid output slots.
            assert_eq!(
                unsafe {
                    ctai_wasm_session_info(
                        init_ch,
                        &mut info_suite,
                        &mut info_epoch,
                        &mut info_tx,
                        &mut info_rx,
                    )
                },
                CTAI_OK
            );
            assert_eq!(info_suite, u32::from(suite_id));
            assert_eq!(info_epoch, 0);
            assert_eq!(info_tx, 0);
            assert_eq!(info_rx, 0);

            // Invalid key phase limits fail without harming channel; valid 64 succeeds
            assert_eq!(
                ctai_wasm_session_set_key_phase_limit(init_ch, 63),
                CTAI_ERR_MALFORMED_HEADER
            );
            assert_eq!(
                ctai_wasm_session_set_key_phase_limit(init_ch, (1u64 << 20) + 1),
                CTAI_ERR_MALFORMED_HEADER
            );
            assert_eq!(ctai_wasm_session_set_key_phase_limit(init_ch, 64), CTAI_OK);

            // Frame wire len + overlap + BUFFER_TOO_SMALL + roundtrip
            let pt = b"wasm-session-hot-path-frame";
            let mut wire_len = 0u32;
            // SAFETY: Valid output slot.
            assert_eq!(
                unsafe {
                    ctai_wasm_session_frame_wire_len(init_ch, pt.len() as u32, &mut wire_len)
                },
                CTAI_OK
            );
            assert!(wire_len as usize > pt.len());

            // Overlap guard on seal_frame_into must NOT clobber input or advance session
            let mut shared = [0xAAu8; 256];
            let mut written = 0usize;
            // SAFETY: Intentionally overlapping buffers to test overlap rejection.
            assert_eq!(
                unsafe {
                    ctai_wasm_session_seal_frame_into(
                        init_ch,
                        shared.as_ptr(),
                        32,
                        shared.as_mut_ptr(),
                        256,
                        &mut written,
                    )
                },
                CTAI_ERR_INVALID_ARGUMENT
            );
            assert!(shared.iter().all(|&b| b == 0xAA));

            // BUFFER_TOO_SMALL on seal_frame_into reports exact required len without advancing
            let mut tiny = [0u8; 16];
            let mut req_len = 0usize;
            // SAFETY: Disjoint valid buffers.
            assert_eq!(
                unsafe {
                    ctai_wasm_session_seal_frame_into(
                        init_ch,
                        pt.as_ptr(),
                        pt.len(),
                        tiny.as_mut_ptr(),
                        tiny.len(),
                        &mut req_len,
                    )
                },
                CTAI_ERR_BUFFER_TOO_SMALL
            );
            assert_eq!(req_len, wire_len as usize);

            // Seal properly
            let mut frame = vec![0u8; wire_len as usize];
            let mut sealed_len = 0usize;
            // SAFETY: Disjoint valid buffers.
            assert_eq!(
                unsafe {
                    ctai_wasm_session_seal_frame_into(
                        init_ch,
                        pt.as_ptr(),
                        pt.len(),
                        frame.as_mut_ptr(),
                        frame.len(),
                        &mut sealed_len,
                    )
                },
                CTAI_OK
            );
            assert_eq!(sealed_len, wire_len as usize);

            // Overlap guard on open_frame_into
            let mut frame_copy = frame.clone();
            let mut out_sep = [0x55u8; 128];
            // SAFETY: `out_written_ptr` intentionally aliases `frame_copy`.
            assert_eq!(
                unsafe {
                    ctai_wasm_session_open_frame_into(
                        resp_ch,
                        frame_copy.as_ptr(),
                        frame_copy.len(),
                        out_sep.as_mut_ptr(),
                        out_sep.len(),
                        frame_copy.as_mut_ptr().cast::<usize>(),
                    )
                },
                CTAI_ERR_INVALID_ARGUMENT
            );
            assert_eq!(frame_copy, frame);
            assert!(out_sep.iter().all(|&b| b == 0x55));

            // BUFFER_TOO_SMALL on open_frame_into sets required pt_len without mutating replay window
            let mut small_pt = [0u8; 4];
            let mut need_pt = 0usize;
            // SAFETY: Disjoint valid buffers.
            assert_eq!(
                unsafe {
                    ctai_wasm_session_open_frame_into(
                        resp_ch,
                        frame.as_ptr(),
                        frame.len(),
                        small_pt.as_mut_ptr(),
                        small_pt.len(),
                        &mut need_pt,
                    )
                },
                CTAI_ERR_BUFFER_TOO_SMALL
            );
            assert_eq!(need_pt, pt.len());

            // Tampered frame fails authentication and wipes output slice without mutating replay window
            let mut bad_frame = frame.clone();
            if let Some(last) = bad_frame.last_mut() {
                *last ^= 0x01;
            }
            let mut wipe_check = [0xCCu8; 64];
            let mut bad_written = 99usize;
            // SAFETY: Disjoint valid buffers.
            assert_eq!(
                unsafe {
                    ctai_wasm_session_open_frame_into(
                        resp_ch,
                        bad_frame.as_ptr(),
                        bad_frame.len(),
                        wipe_check.as_mut_ptr(),
                        wipe_check.len(),
                        &mut bad_written,
                    )
                },
                CTAI_ERR_AUTHENTICATION_FAILED
            );
            assert_eq!(bad_written, 0);
            assert_eq!(
                wipe_check.get(..pt.len()),
                Some(vec![0u8; pt.len()].as_slice())
            );

            // Original valid frame still opens cleanly!
            let mut opened = vec![0u8; pt.len()];
            let mut opened_len = 0usize;
            // SAFETY: Disjoint valid buffers.
            assert_eq!(
                unsafe {
                    ctai_wasm_session_open_frame_into(
                        resp_ch,
                        frame.as_ptr(),
                        frame.len(),
                        opened.as_mut_ptr(),
                        opened.len(),
                        &mut opened_len,
                    )
                },
                CTAI_OK
            );
            assert_eq!(opened_len, pt.len());
            assert_eq!(opened.as_slice(), pt);

            // Replay of same frame must fail with STREAM_STATE_VIOLATION
            // SAFETY: Disjoint valid buffers.
            assert_eq!(
                unsafe {
                    ctai_wasm_session_open_frame_into(
                        resp_ch,
                        frame.as_ptr(),
                        frame.len(),
                        opened.as_mut_ptr(),
                        opened.len(),
                        &mut opened_len,
                    )
                },
                CTAI_ERR_STREAM_STATE_VIOLATION
            );

            // Responder cannot initiate PQ rekey
            let mut resp_rk = 99u32;
            let mut resp_rw_ptr = 99usize;
            let mut resp_rw_len = 99usize;
            // SAFETY: Valid slices and output slots.
            assert_eq!(
                unsafe {
                    ctai_wasm_session_initiate_pq_rekey(
                        resp_ch,
                        policy_preset,
                        3,
                        0,
                        resp_ek.as_ptr(),
                        resp_ek.len(),
                        &mut resp_rk,
                        &mut resp_rw_ptr,
                        &mut resp_rw_len,
                    )
                },
                CTAI_ERR_STREAM_STATE_VIOLATION
            );
            assert_eq!((resp_rk, resp_rw_ptr, resp_rw_len), (0, 0, 0));

            // Initiator initiates PQ rekey -> cancel -> re-initiate -> apply -> activate
            let mut rk_h1 = 0u32;
            let mut rw1_ptr = 0usize;
            let mut rw1_len = 0usize;
            // SAFETY: Valid slices and output slots.
            assert_eq!(
                unsafe {
                    ctai_wasm_session_initiate_pq_rekey(
                        init_ch,
                        policy_preset,
                        3,
                        0,
                        resp_ek.as_ptr(),
                        resp_ek.len(),
                        &mut rk_h1,
                        &mut rw1_ptr,
                        &mut rw1_len,
                    )
                },
                CTAI_OK
            );
            // SAFETY: Valid buffer returned by `ctai_wasm_session_initiate_pq_rekey`.
            let _rw1 = unsafe { take_buf(rw1_ptr, rw1_len) };
            assert_eq!(ctai_wasm_session_cancel_pending_pq_rekey(init_ch), CTAI_OK);
            assert_eq!(
                ctai_wasm_session_activate_pq_rekey(init_ch, rk_h1),
                CTAI_ERR_STREAM_STATE_VIOLATION
            );
            assert_eq!(ctai_wasm_session_pending_rekey_free(rk_h1), CTAI_OK);

            let mut rk_h2 = 0u32;
            let mut rw2_ptr = 0usize;
            let mut rw2_len = 0usize;
            // SAFETY: Valid slices and output slots.
            assert_eq!(
                unsafe {
                    ctai_wasm_session_initiate_pq_rekey(
                        init_ch,
                        policy_preset,
                        3,
                        0,
                        resp_ek.as_ptr(),
                        resp_ek.len(),
                        &mut rk_h2,
                        &mut rw2_ptr,
                        &mut rw2_len,
                    )
                },
                CTAI_OK
            );
            // SAFETY: Valid buffer returned by `ctai_wasm_session_initiate_pq_rekey`.
            let rw2 = unsafe { take_buf(rw2_ptr, rw2_len) };

            // Responder applies rekey, initiator activates
            // SAFETY: Valid slice.
            assert_eq!(
                unsafe {
                    ctai_wasm_session_apply_pq_rekey_expanded(
                        resp_ch,
                        policy_preset,
                        3,
                        0,
                        resp_dk_handle,
                        rw2.as_ptr(),
                        rw2.len(),
                    )
                },
                CTAI_OK
            );
            assert_eq!(ctai_wasm_session_activate_pq_rekey(init_ch, rk_h2), CTAI_OK);
            // Consumed rk_h2 free is idempotent no-op
            assert_eq!(ctai_wasm_session_pending_rekey_free(rk_h2), CTAI_OK);

            // Verify rekey_epoch == 1 on both sides and post-rekey frame works
            // SAFETY: Valid output slots.
            assert_eq!(
                unsafe {
                    ctai_wasm_session_info(
                        init_ch,
                        &mut info_suite,
                        &mut info_epoch,
                        &mut info_tx,
                        &mut info_rx,
                    )
                },
                CTAI_OK
            );
            assert_eq!(info_epoch, 1);

            let post_pt = b"post-rekey-epoch-1";
            let mut post_wire_len = 0u32;
            // SAFETY: Valid output slot.
            assert_eq!(
                unsafe {
                    ctai_wasm_session_frame_wire_len(
                        init_ch,
                        post_pt.len() as u32,
                        &mut post_wire_len,
                    )
                },
                CTAI_OK
            );
            let mut post_frame = vec![0u8; post_wire_len as usize];
            let mut post_written = 0usize;
            // SAFETY: Disjoint valid buffers.
            assert_eq!(
                unsafe {
                    ctai_wasm_session_seal_frame_into(
                        init_ch,
                        post_pt.as_ptr(),
                        post_pt.len(),
                        post_frame.as_mut_ptr(),
                        post_frame.len(),
                        &mut post_written,
                    )
                },
                CTAI_OK
            );
            let mut post_open = vec![0u8; post_pt.len()];
            let mut post_open_len = 0usize;
            // SAFETY: Disjoint valid buffers.
            assert_eq!(
                unsafe {
                    ctai_wasm_session_open_frame_into(
                        resp_ch,
                        post_frame.as_ptr(),
                        post_written,
                        post_open.as_mut_ptr(),
                        post_open.len(),
                        &mut post_open_len,
                    )
                },
                CTAI_OK
            );
            assert_eq!(post_open.as_slice(), post_pt);

            assert_eq!(ctai_wasm_session_channel_free(init_ch), CTAI_OK);
            assert_eq!(ctai_wasm_session_channel_free(init_ch), CTAI_OK);
            assert_eq!(ctai_wasm_session_channel_free(resp_ch), CTAI_OK);
            ctai_wasm_kem_key_free(resp_dk_handle);

            // Freed/invalid handle checks
            assert_eq!(
                ctai_wasm_session_set_key_phase_limit(init_ch, 64),
                CTAI_ERR_STREAM_STATE_VIOLATION
            );
            assert_eq!(
                ctai_wasm_session_cancel_pending_pq_rekey(0),
                CTAI_ERR_STREAM_STATE_VIOLATION
            );
            assert_eq!(ctai_wasm_session_channel_free(0), CTAI_OK);
            assert_eq!(ctai_wasm_session_pending_free(0), CTAI_OK);
            assert_eq!(ctai_wasm_session_pending_rekey_free(0), CTAI_OK);
        }
    }

    #[test]
    #[allow(unsafe_code)]
    fn wasm_merkle_batch_sign_verify_bounds_and_invalid_handles() {
        for (suite_id, policy_preset) in [(0x0102u16, 0u32), (0x0201u16, 2u32)] {
            let mut sig_seed = [0u8; 64];
            let mut vk_ptr = 0usize;
            let mut vk_len = 0usize;
            // SAFETY: Valid stack buffers and slots.
            assert_eq!(
                unsafe {
                    ctai_wasm_sig_keygen(
                        suite_id,
                        2,
                        sig_seed.as_mut_ptr(),
                        &mut vk_ptr,
                        &mut vk_len,
                    )
                },
                CTAI_OK
            );
            // SAFETY: Valid buffer returned by `ctai_wasm_sig_keygen`.
            let sender_vk = unsafe { take_buf(vk_ptr, vk_len) };

            let mut sig_handle = 0u32;
            // SAFETY: Valid seed pointer and output handle slot.
            assert_eq!(
                unsafe {
                    ctai_wasm_sig_key_prepare(suite_id, sig_seed.as_ptr(), 2, &mut sig_handle)
                },
                CTAI_OK
            );
            assert_ne!(sig_handle, 0);

            let items: Vec<Vec<u8>> = (0..11)
                .map(|i| {
                    if i == 0 {
                        Vec::new()
                    } else {
                        format!("merkle-leaf-{suite_id:#06x}-{i}").into_bytes()
                    }
                })
                .collect();
            let ptrs: Vec<usize> = items
                .iter()
                .map(|m| if m.is_empty() { 0 } else { m.as_ptr() as usize })
                .collect();
            let lens: Vec<usize> = items.iter().map(Vec::len).collect();
            let aad = b"merkle-batch-aad";

            // Bounds checks: 0 count, > 65536 count, > 256 MiB aggregate cap, suite mismatch
            let mut bad_batch = 99u32;
            // SAFETY: Pointers valid; count == 0 fails before dereference.
            assert_eq!(
                unsafe {
                    ctai_wasm_merkle_sign_batch_prepared(
                        suite_id,
                        policy_preset,
                        2,
                        0,
                        sig_handle,
                        ptrs.as_ptr(),
                        lens.as_ptr(),
                        0,
                        aad.as_ptr(),
                        aad.len(),
                        &mut bad_batch,
                    )
                },
                CTAI_ERR_MALFORMED_HEADER
            );
            assert_eq!(bad_batch, 0);

            // SAFETY: Count > MAX_MERKLE_BATCH_ITEMS fails before dereference.
            assert_eq!(
                unsafe {
                    ctai_wasm_merkle_sign_batch_prepared(
                        suite_id,
                        policy_preset,
                        2,
                        0,
                        sig_handle,
                        ptrs.as_ptr(),
                        lens.as_ptr(),
                        MAX_MERKLE_BATCH_ITEMS + 1,
                        aad.as_ptr(),
                        aad.len(),
                        &mut bad_batch,
                    )
                },
                CTAI_ERR_MALFORMED_HEADER
            );

            // Aggregate leaf cap (> 256 MiB) rejected before dereferencing leaf slices
            let huge_ptrs = [0x1000usize, 0x1000usize];
            let huge_lens = [128 * 1024 * 1024usize, 128 * 1024 * 1024 + 1];
            // SAFETY: `huge_ptrs`/`huge_lens` have 2 valid entries; aggregate cap trips before `read_slice`.
            assert_eq!(
                unsafe {
                    ctai_wasm_merkle_sign_batch_prepared(
                        suite_id,
                        policy_preset,
                        2,
                        0,
                        sig_handle,
                        huge_ptrs.as_ptr(),
                        huge_lens.as_ptr(),
                        2,
                        aad.as_ptr(),
                        aad.len(),
                        &mut bad_batch,
                    )
                },
                CTAI_ERR_INVALID_ARGUMENT
            );

            let wrong_suite = if suite_id == 0x0201 { 0x0102 } else { 0x0201 };
            // SAFETY: Valid descriptor arrays.
            assert_eq!(
                unsafe {
                    ctai_wasm_merkle_sign_batch_prepared(
                        wrong_suite,
                        policy_preset,
                        2,
                        0,
                        sig_handle,
                        ptrs.as_ptr(),
                        lens.as_ptr(),
                        items.len(),
                        aad.as_ptr(),
                        aad.len(),
                        &mut bad_batch,
                    )
                },
                CTAI_ERR_INVALID_ARGUMENT
            );

            // Sign valid 11-leaf batch
            let mut batch_h = 0u32;
            // SAFETY: Valid descriptor arrays and output slot.
            assert_eq!(
                unsafe {
                    ctai_wasm_merkle_sign_batch_prepared(
                        suite_id,
                        policy_preset,
                        2,
                        0,
                        sig_handle,
                        ptrs.as_ptr(),
                        lens.as_ptr(),
                        items.len(),
                        aad.as_ptr(),
                        aad.len(),
                        &mut batch_h,
                    )
                },
                CTAI_OK
            );
            assert_ne!(batch_h, 0);

            let mut leaf_count = 0u32;
            // SAFETY: Valid output slot.
            assert_eq!(
                unsafe { ctai_wasm_merkle_batch_leaf_count(batch_h, &mut leaf_count) },
                CTAI_OK
            );
            assert_eq!(leaf_count as usize, items.len());

            let mut hdr_ptr = 0usize;
            let mut hdr_len = 0usize;
            // SAFETY: Valid output slots.
            assert_eq!(
                unsafe { ctai_wasm_merkle_batch_header(batch_h, &mut hdr_ptr, &mut hdr_len) },
                CTAI_OK
            );
            // SAFETY: Valid buffer returned by `ctai_wasm_merkle_batch_header`.
            let header = unsafe { take_buf(hdr_ptr, hdr_len) };

            // Out-of-bounds proof index fails with MALFORMED_HEADER
            let mut oob_ptr = 99usize;
            let mut oob_len = 99usize;
            // SAFETY: Valid output slots.
            assert_eq!(
                unsafe {
                    ctai_wasm_merkle_batch_extract_proof(
                        batch_h,
                        leaf_count,
                        &mut oob_ptr,
                        &mut oob_len,
                    )
                },
                CTAI_ERR_MALFORMED_HEADER
            );
            assert_eq!((oob_ptr, oob_len), (0, 0));

            // Verify header once -> verify every leaf proof + reject tamper
            let mut root_h = 0u32;
            // SAFETY: Valid slices and output slot.
            assert_eq!(
                unsafe {
                    ctai_wasm_merkle_verify_header(
                        suite_id,
                        policy_preset,
                        2,
                        0,
                        sender_vk.as_ptr(),
                        sender_vk.len(),
                        header.as_ptr(),
                        header.len(),
                        aad.as_ptr(),
                        aad.len(),
                        &mut root_h,
                    )
                },
                CTAI_OK
            );
            assert_ne!(root_h, 0);

            for (idx, item) in items.iter().enumerate() {
                let mut p_ptr = 0usize;
                let mut p_len = 0usize;
                // SAFETY: Valid output slots.
                assert_eq!(
                    unsafe {
                        ctai_wasm_merkle_batch_extract_proof(
                            batch_h, idx as u32, &mut p_ptr, &mut p_len,
                        )
                    },
                    CTAI_OK
                );
                // SAFETY: Valid buffer returned by `ctai_wasm_merkle_batch_extract_proof`.
                let proof = unsafe { take_buf(p_ptr, p_len) };

                let item_ptr = if item.is_empty() {
                    core::ptr::null()
                } else {
                    item.as_ptr()
                };
                // SAFETY: Valid message and proof slices.
                assert_eq!(
                    unsafe {
                        ctai_wasm_merkle_verify_item_proof(
                            root_h,
                            item_ptr,
                            item.len(),
                            proof.as_ptr(),
                            proof.len(),
                        )
                    },
                    CTAI_OK
                );

                // Tampered message fails closed
                let bad_msg = b"tampered-item";
                // SAFETY: Valid message and proof slices.
                assert_eq!(
                    unsafe {
                        ctai_wasm_merkle_verify_item_proof(
                            root_h,
                            bad_msg.as_ptr(),
                            bad_msg.len(),
                            proof.as_ptr(),
                            proof.len(),
                        )
                    },
                    CTAI_ERR_AUTHENTICATION_FAILED
                );
            }

            // Free handles + verify invalid handle rejection
            assert_eq!(ctai_wasm_merkle_batch_free(batch_h), CTAI_OK);
            assert_eq!(ctai_wasm_merkle_batch_free(batch_h), CTAI_OK);
            assert_eq!(ctai_wasm_merkle_verified_root_free(root_h), CTAI_OK);
            assert_eq!(ctai_wasm_merkle_verified_root_free(root_h), CTAI_OK);
            assert_eq!(ctai_wasm_merkle_batch_free(0), CTAI_OK);
            assert_eq!(ctai_wasm_merkle_verified_root_free(0), CTAI_OK);
            ctai_wasm_sig_key_free(sig_handle);

            // SAFETY: Valid output slot; `batch_h` is already freed.
            assert_eq!(
                unsafe { ctai_wasm_merkle_batch_leaf_count(batch_h, &mut leaf_count) },
                CTAI_ERR_INVALID_ARGUMENT
            );
            // SAFETY: Valid slices; `root_h` is already freed.
            assert_eq!(
                unsafe {
                    ctai_wasm_merkle_verify_item_proof(root_h, b"x".as_ptr(), 1, b"y".as_ptr(), 1)
                },
                CTAI_ERR_INVALID_ARGUMENT
            );
        }
    }

    #[test]
    #[allow(unsafe_code)]
    fn wasm_abi_production_v1_allowlist_presets() {
        const PROD_V1_SOVEREIGN: u32 = 6;
        const PROD_V1_COMPACT: u32 = 7;
        const PROD_V1_ANY: u32 = 8;

        struct SuiteFixture {
            suite_id: u16,
            kem_seed: [u8; 64],
            ek: Vec<u8>,
            sig_seed: [u8; 64],
            vk: Vec<u8>,
            sealed_env: Vec<u8>,
            signed_env: Vec<u8>,
        }

        let suite_specs: &[(u16, u32)] = &[
            (0x0101, 1),
            (0x0102, 0),
            (0x0103, 4),
            (0x0112, 0),
            (0x0113, 0),
            (0x0114, 5),
            (0x0201, 2),
            (0x0301, 3),
        ];

        let pt = b"prod-v1-allowlist-payload";
        let aad = b"prod-v1-allowlist-aad";
        let mut fixtures = Vec::with_capacity(suite_specs.len());

        for &(suite_id, general_preset) in suite_specs {
            let mut kem_seed = [0u8; 64];
            let mut ek_ptr = 0usize;
            let mut ek_len = 0usize;
            // SAFETY: Valid stack buffers and output slots.
            assert_eq!(
                unsafe {
                    ctai_wasm_kem_keygen(
                        suite_id,
                        2,
                        kem_seed.as_mut_ptr(),
                        &mut ek_ptr,
                        &mut ek_len,
                    )
                },
                CTAI_OK
            );
            // SAFETY: Buffer allocated by `ctai_wasm_kem_keygen`.
            let ek = unsafe { take_buf(ek_ptr, ek_len) };

            let mut sig_seed = [0u8; 64];
            let mut vk_ptr = 0usize;
            let mut vk_len = 0usize;
            // SAFETY: Valid stack buffers and output slots.
            assert_eq!(
                unsafe {
                    ctai_wasm_sig_keygen(
                        suite_id,
                        2,
                        sig_seed.as_mut_ptr(),
                        &mut vk_ptr,
                        &mut vk_len,
                    )
                },
                CTAI_OK
            );
            // SAFETY: Buffer allocated by `ctai_wasm_sig_keygen`.
            let vk = unsafe { take_buf(vk_ptr, vk_len) };

            // Produce baseline 0x01 and 0x03 envelopes under each suite's permissive preset
            // so we can verify rejected suites fail on BOTH seal/sign AND open/verify.
            let mut env_ptr = 0usize;
            let mut env_len = 0usize;
            // SAFETY: Valid input slices and output slots.
            assert_eq!(
                unsafe {
                    ctai_wasm_seal(
                        suite_id,
                        general_preset,
                        2,
                        0,
                        ek.as_ptr(),
                        ek.len(),
                        core::ptr::null(),
                        0,
                        pt.as_ptr(),
                        pt.len(),
                        aad.as_ptr(),
                        aad.len(),
                        &mut env_ptr,
                        &mut env_len,
                    )
                },
                CTAI_OK
            );
            // SAFETY: Buffer allocated by `ctai_wasm_seal`.
            let sealed_env = unsafe { take_buf(env_ptr, env_len) };

            let mut sig_ptr = 0usize;
            let mut sig_len = 0usize;
            // SAFETY: Valid input slices and output slots.
            assert_eq!(
                unsafe {
                    ctai_wasm_sign(
                        suite_id,
                        general_preset,
                        2,
                        sig_seed.as_ptr(),
                        2,
                        pt.as_ptr(),
                        pt.len(),
                        aad.as_ptr(),
                        aad.len(),
                        0,
                        &mut sig_ptr,
                        &mut sig_len,
                    )
                },
                CTAI_OK
            );
            // SAFETY: Buffer allocated by `ctai_wasm_sign`.
            let signed_env = unsafe { take_buf(sig_ptr, sig_len) };

            fixtures.push(SuiteFixture {
                suite_id,
                kem_seed,
                ek,
                sig_seed,
                vk,
                sealed_env,
                signed_env,
            });
        }

        // Preset 9 remains an invalid policy preset.
        if let Some(f0102) = fixtures.iter().find(|f| f.suite_id == 0x0102) {
            let mut p = 0usize;
            let mut l = 0usize;
            // SAFETY: Valid slices and output slots.
            assert_eq!(
                unsafe {
                    ctai_wasm_seal(
                        0x0102,
                        9,
                        2,
                        0,
                        f0102.ek.as_ptr(),
                        f0102.ek.len(),
                        core::ptr::null(),
                        0,
                        pt.as_ptr(),
                        pt.len(),
                        aad.as_ptr(),
                        aad.len(),
                        &mut p,
                        &mut l,
                    )
                },
                CTAI_ERR_INVALID_ARGUMENT
            );
        }

        // Helper verifying full 0x01-0x04 roundtrip for an accepted (preset, suite) pair.
        let verify_v1_accepts_core_ops = |preset: u32, fx: &SuiteFixture| {
            let suite_id = fx.suite_id;
            // 0x01 SingleRecip (signed StE)
            let mut env_ptr = 0usize;
            let mut env_len = 0usize;
            // SAFETY: Valid input slices and output slots.
            assert_eq!(
                unsafe {
                    ctai_wasm_seal(
                        suite_id,
                        preset,
                        2,
                        1,
                        fx.ek.as_ptr(),
                        fx.ek.len(),
                        fx.sig_seed.as_ptr(),
                        2,
                        pt.as_ptr(),
                        pt.len(),
                        aad.as_ptr(),
                        aad.len(),
                        &mut env_ptr,
                        &mut env_len,
                    )
                },
                CTAI_OK
            );
            // SAFETY: Buffer allocated by `ctai_wasm_seal`.
            let env = unsafe { take_buf(env_ptr, env_len) };

            let mut out_ptr = 0usize;
            let mut out_len = 0usize;
            // SAFETY: Valid input slices and output slots.
            assert_eq!(
                unsafe {
                    ctai_wasm_open(
                        suite_id,
                        preset,
                        2,
                        1,
                        fx.kem_seed.as_ptr(),
                        2,
                        fx.vk.as_ptr(),
                        fx.vk.len(),
                        env.as_ptr(),
                        env.len(),
                        aad.as_ptr(),
                        aad.len(),
                        &mut out_ptr,
                        &mut out_len,
                    )
                },
                CTAI_OK
            );
            // SAFETY: Buffer allocated by `ctai_wasm_open`.
            assert_eq!(unsafe { take_buf(out_ptr, out_len) }, pt);

            // 0x02 MultiRecip
            let packed = pack_eks(&[&fx.ek]);
            let mut m_ptr = 0usize;
            let mut m_len = 0usize;
            // SAFETY: Valid input slices and output slots.
            assert_eq!(
                unsafe {
                    ctai_wasm_multi_seal(
                        suite_id,
                        preset,
                        2,
                        1,
                        packed.as_ptr(),
                        packed.len(),
                        0,
                        fx.sig_seed.as_ptr(),
                        2,
                        pt.as_ptr(),
                        pt.len(),
                        aad.as_ptr(),
                        aad.len(),
                        &mut m_ptr,
                        &mut m_len,
                    )
                },
                CTAI_OK
            );
            // SAFETY: Buffer allocated by `ctai_wasm_multi_seal`.
            let multi_env = unsafe { take_buf(m_ptr, m_len) };

            let mut mo_ptr = 0usize;
            let mut mo_len = 0usize;
            // SAFETY: Valid input slices and output slots.
            assert_eq!(
                unsafe {
                    ctai_wasm_multi_open(
                        suite_id,
                        preset,
                        2,
                        1,
                        fx.kem_seed.as_ptr(),
                        2,
                        fx.vk.as_ptr(),
                        fx.vk.len(),
                        multi_env.as_ptr(),
                        multi_env.len(),
                        aad.as_ptr(),
                        aad.len(),
                        &mut mo_ptr,
                        &mut mo_len,
                    )
                },
                CTAI_OK
            );
            // SAFETY: Buffer allocated by `ctai_wasm_multi_open`.
            assert_eq!(unsafe { take_buf(mo_ptr, mo_len) }, pt);

            // 0x03 Signed
            let mut s_ptr = 0usize;
            let mut s_len = 0usize;
            // SAFETY: Valid input slices and output slots.
            assert_eq!(
                unsafe {
                    ctai_wasm_sign(
                        suite_id,
                        preset,
                        2,
                        fx.sig_seed.as_ptr(),
                        2,
                        pt.as_ptr(),
                        pt.len(),
                        aad.as_ptr(),
                        aad.len(),
                        0,
                        &mut s_ptr,
                        &mut s_len,
                    )
                },
                CTAI_OK
            );
            // SAFETY: Buffer allocated by `ctai_wasm_sign`.
            let signed = unsafe { take_buf(s_ptr, s_len) };

            let mut v_ptr = 0usize;
            let mut v_len = 0usize;
            // SAFETY: Valid input slices and output slots.
            assert_eq!(
                unsafe {
                    ctai_wasm_verify(
                        suite_id,
                        preset,
                        2,
                        fx.vk.as_ptr(),
                        fx.vk.len(),
                        signed.as_ptr(),
                        signed.len(),
                        core::ptr::null(),
                        0,
                        0,
                        aad.as_ptr(),
                        aad.len(),
                        &mut v_ptr,
                        &mut v_len,
                    )
                },
                CTAI_OK
            );
            // SAFETY: Buffer allocated by `ctai_wasm_verify`.
            assert_eq!(unsafe { take_buf(v_ptr, v_len) }, pt);

            // 0x04 StreamChunk
            let mut st = CTAI_ERR_INTERNAL_PANIC;
            // SAFETY: Valid input slices and status output slot.
            let sealer_h = unsafe {
                ctai_wasm_stream_sealer_new(
                    suite_id,
                    preset,
                    2,
                    0,
                    fx.ek.as_ptr(),
                    fx.ek.len(),
                    aad.as_ptr(),
                    aad.len(),
                    &mut st,
                )
            };
            assert_eq!(st, CTAI_OK);
            assert_ne!(sealer_h, 0);
            let mut chunk_ptr = 0usize;
            let mut chunk_len = 0usize;
            // SAFETY: Valid handle, slice, and output slots.
            assert_eq!(
                unsafe {
                    ctai_wasm_stream_sealer_seal_chunk(
                        sealer_h,
                        pt.as_ptr(),
                        pt.len(),
                        1,
                        &mut chunk_ptr,
                        &mut chunk_len,
                    )
                },
                CTAI_OK
            );
            ctai_wasm_stream_sealer_free(sealer_h);
            // SAFETY: Buffer allocated by `ctai_wasm_stream_sealer_seal_chunk`.
            let chunk = unsafe { take_buf(chunk_ptr, chunk_len) };

            let mut op_st = CTAI_ERR_INTERNAL_PANIC;
            // SAFETY: Valid input slices and status output slot.
            let opener_h = unsafe {
                ctai_wasm_stream_opener_new(
                    suite_id,
                    preset,
                    2,
                    0,
                    fx.kem_seed.as_ptr(),
                    2,
                    aad.as_ptr(),
                    aad.len(),
                    &mut op_st,
                )
            };
            assert_eq!(op_st, CTAI_OK);
            assert_ne!(opener_h, 0);
            let mut dec_ptr = 0usize;
            let mut dec_len = 0usize;
            // SAFETY: Valid handle, chunk slice, and output slots.
            assert_eq!(
                unsafe {
                    ctai_wasm_stream_opener_open_chunk(
                        opener_h,
                        chunk.as_ptr(),
                        chunk.len(),
                        &mut dec_ptr,
                        &mut dec_len,
                    )
                },
                CTAI_OK
            );
            assert_eq!(ctai_wasm_stream_opener_finish(opener_h), CTAI_OK);
            ctai_wasm_stream_opener_free(opener_h);
            // SAFETY: Buffer allocated by `ctai_wasm_stream_opener_open_chunk`.
            assert_eq!(unsafe { take_buf(dec_ptr, dec_len) }, pt);
        };

        // Helper verifying rejected suites fail closed with POLICY_VIOLATION across 0x01-0x04.
        let verify_v1_rejects_suite = |preset: u32, fx: &SuiteFixture| {
            let suite_id = fx.suite_id;
            let mut p = 0usize;
            let mut l = 0usize;

            // SAFETY: Valid slices and output slots.
            assert_eq!(
                unsafe {
                    ctai_wasm_seal(
                        suite_id,
                        preset,
                        2,
                        0,
                        fx.ek.as_ptr(),
                        fx.ek.len(),
                        core::ptr::null(),
                        0,
                        pt.as_ptr(),
                        pt.len(),
                        aad.as_ptr(),
                        aad.len(),
                        &mut p,
                        &mut l,
                    )
                },
                CTAI_ERR_POLICY_VIOLATION
            );
            // SAFETY: Valid slices and output slots.
            assert_eq!(
                unsafe {
                    ctai_wasm_open(
                        suite_id,
                        preset,
                        2,
                        0,
                        fx.kem_seed.as_ptr(),
                        2,
                        core::ptr::null(),
                        0,
                        fx.sealed_env.as_ptr(),
                        fx.sealed_env.len(),
                        aad.as_ptr(),
                        aad.len(),
                        &mut p,
                        &mut l,
                    )
                },
                CTAI_ERR_POLICY_VIOLATION
            );
            let packed = pack_eks(&[&fx.ek]);
            // SAFETY: Valid slices and output slots.
            assert_eq!(
                unsafe {
                    ctai_wasm_multi_seal(
                        suite_id,
                        preset,
                        2,
                        0,
                        packed.as_ptr(),
                        packed.len(),
                        0,
                        core::ptr::null(),
                        0,
                        pt.as_ptr(),
                        pt.len(),
                        aad.as_ptr(),
                        aad.len(),
                        &mut p,
                        &mut l,
                    )
                },
                CTAI_ERR_POLICY_VIOLATION
            );
            // SAFETY: Valid slices and output slots.
            assert_eq!(
                unsafe {
                    ctai_wasm_sign(
                        suite_id,
                        preset,
                        2,
                        fx.sig_seed.as_ptr(),
                        2,
                        pt.as_ptr(),
                        pt.len(),
                        aad.as_ptr(),
                        aad.len(),
                        0,
                        &mut p,
                        &mut l,
                    )
                },
                CTAI_ERR_POLICY_VIOLATION
            );
            // SAFETY: Valid slices and output slots.
            assert_eq!(
                unsafe {
                    ctai_wasm_verify(
                        suite_id,
                        preset,
                        2,
                        fx.vk.as_ptr(),
                        fx.vk.len(),
                        fx.signed_env.as_ptr(),
                        fx.signed_env.len(),
                        core::ptr::null(),
                        0,
                        0,
                        aad.as_ptr(),
                        aad.len(),
                        &mut p,
                        &mut l,
                    )
                },
                CTAI_ERR_POLICY_VIOLATION
            );
            let mut st = CTAI_OK;
            // SAFETY: Valid slices and status output slot.
            let sealer_h = unsafe {
                ctai_wasm_stream_sealer_new(
                    suite_id,
                    preset,
                    2,
                    0,
                    fx.ek.as_ptr(),
                    fx.ek.len(),
                    aad.as_ptr(),
                    aad.len(),
                    &mut st,
                )
            };
            assert_eq!(sealer_h, 0);
            assert_eq!(st, CTAI_ERR_POLICY_VIOLATION);
        };

        // Helper verifying 0x05 SessionChannel and 0x07 MerkleBatchSigned are always rejected
        // under PRODUCTION_V1_* presets even for in-scope suites (0x0102 / 0x0201).
        let verify_v1_rejects_v03_ops = |preset: u32, fx: &SuiteFixture, general_preset: u32| {
            let suite_id = fx.suite_id;
            let mut dk_h = 0u32;
            let mut sk_h = 0u32;
            // SAFETY: Valid seeds and output slots.
            assert_eq!(
                unsafe { ctai_wasm_kem_key_expand(suite_id, fx.kem_seed.as_ptr(), 2, &mut dk_h) },
                CTAI_OK
            );
            // SAFETY: Valid seed and output slot.
            assert_eq!(
                unsafe { ctai_wasm_sig_key_prepare(suite_id, fx.sig_seed.as_ptr(), 2, &mut sk_h) },
                CTAI_OK
            );

            // 0x05 initiate rejected
            let mut pend_h = 0u32;
            let mut hello_ptr = 0usize;
            let mut hello_len = 0usize;
            // SAFETY: Valid slices and output slots.
            assert_eq!(
                unsafe {
                    ctai_wasm_session_initiate(
                        suite_id,
                        preset,
                        2,
                        0,
                        fx.ek.as_ptr(),
                        fx.ek.len(),
                        aad.as_ptr(),
                        aad.len(),
                        &mut pend_h,
                        &mut hello_ptr,
                        &mut hello_len,
                    )
                },
                CTAI_ERR_POLICY_VIOLATION
            );

            // Create a valid 0x05 handshake & rekey wire under general_preset, then confirm
            // accept_expanded, initiate_pq_rekey, and apply_pq_rekey_expanded reject preset.
            // SAFETY: Valid slices and output slots.
            assert_eq!(
                unsafe {
                    ctai_wasm_session_initiate(
                        suite_id,
                        general_preset,
                        2,
                        0,
                        fx.ek.as_ptr(),
                        fx.ek.len(),
                        aad.as_ptr(),
                        aad.len(),
                        &mut pend_h,
                        &mut hello_ptr,
                        &mut hello_len,
                    )
                },
                CTAI_OK
            );
            // SAFETY: Buffer allocated by `ctai_wasm_session_initiate`.
            let client_hello = unsafe { take_buf(hello_ptr, hello_len) };

            let mut ch_resp_bad = 0u32;
            let mut sh_ptr = 0usize;
            let mut sh_len = 0usize;
            // SAFETY: Valid slices and output slots.
            assert_eq!(
                unsafe {
                    ctai_wasm_session_accept_expanded(
                        suite_id,
                        preset,
                        2,
                        0,
                        dk_h,
                        client_hello.as_ptr(),
                        client_hello.len(),
                        aad.as_ptr(),
                        aad.len(),
                        &mut ch_resp_bad,
                        &mut sh_ptr,
                        &mut sh_len,
                    )
                },
                CTAI_ERR_POLICY_VIOLATION
            );

            let mut ch_resp = 0u32;
            // SAFETY: Valid slices and output slots.
            assert_eq!(
                unsafe {
                    ctai_wasm_session_accept_expanded(
                        suite_id,
                        general_preset,
                        2,
                        0,
                        dk_h,
                        client_hello.as_ptr(),
                        client_hello.len(),
                        aad.as_ptr(),
                        aad.len(),
                        &mut ch_resp,
                        &mut sh_ptr,
                        &mut sh_len,
                    )
                },
                CTAI_OK
            );
            // SAFETY: Buffer allocated by `ctai_wasm_session_accept_expanded`.
            let server_hello = unsafe { take_buf(sh_ptr, sh_len) };
            let mut ch_init = 0u32;
            // SAFETY: Valid slice and output slot.
            assert_eq!(
                unsafe {
                    ctai_wasm_session_finish_initiator(
                        pend_h,
                        server_hello.as_ptr(),
                        server_hello.len(),
                        &mut ch_init,
                    )
                },
                CTAI_OK
            );

            let mut rk_h = 0u32;
            let mut rk_ptr = 0usize;
            let mut rk_len = 0usize;
            // SAFETY: Valid slices and output slots.
            assert_eq!(
                unsafe {
                    ctai_wasm_session_initiate_pq_rekey(
                        ch_init,
                        preset,
                        2,
                        0,
                        fx.ek.as_ptr(),
                        fx.ek.len(),
                        &mut rk_h,
                        &mut rk_ptr,
                        &mut rk_len,
                    )
                },
                CTAI_ERR_POLICY_VIOLATION
            );
            // SAFETY: Valid slices and output slots.
            assert_eq!(
                unsafe {
                    ctai_wasm_session_initiate_pq_rekey(
                        ch_init,
                        general_preset,
                        2,
                        0,
                        fx.ek.as_ptr(),
                        fx.ek.len(),
                        &mut rk_h,
                        &mut rk_ptr,
                        &mut rk_len,
                    )
                },
                CTAI_OK
            );
            // SAFETY: Buffer allocated by `ctai_wasm_session_initiate_pq_rekey`.
            let rekey_wire = unsafe { take_buf(rk_ptr, rk_len) };
            // SAFETY: Valid slice.
            assert_eq!(
                unsafe {
                    ctai_wasm_session_apply_pq_rekey_expanded(
                        ch_resp,
                        preset,
                        2,
                        0,
                        dk_h,
                        rekey_wire.as_ptr(),
                        rekey_wire.len(),
                    )
                },
                CTAI_ERR_POLICY_VIOLATION
            );

            assert_eq!(ctai_wasm_session_pending_rekey_free(rk_h), CTAI_OK);
            assert_eq!(ctai_wasm_session_channel_free(ch_init), CTAI_OK);
            assert_eq!(ctai_wasm_session_channel_free(ch_resp), CTAI_OK);

            // 0x07 MerkleBatchSigned sign & verify_header rejected
            let leaf = b"merkle-leaf-0";
            let ptrs = [leaf.as_ptr() as usize];
            let lens = [leaf.len()];
            let mut batch_h = 0u32;
            // SAFETY: Valid descriptor arrays and output slot.
            assert_eq!(
                unsafe {
                    ctai_wasm_merkle_sign_batch_prepared(
                        suite_id,
                        preset,
                        2,
                        0,
                        sk_h,
                        ptrs.as_ptr(),
                        lens.as_ptr(),
                        1,
                        aad.as_ptr(),
                        aad.len(),
                        &mut batch_h,
                    )
                },
                CTAI_ERR_POLICY_VIOLATION
            );

            // Sign under general_preset and ensure verify_header rejects preset.
            // SAFETY: Valid descriptor arrays and output slot.
            assert_eq!(
                unsafe {
                    ctai_wasm_merkle_sign_batch_prepared(
                        suite_id,
                        general_preset,
                        2,
                        0,
                        sk_h,
                        ptrs.as_ptr(),
                        lens.as_ptr(),
                        1,
                        aad.as_ptr(),
                        aad.len(),
                        &mut batch_h,
                    )
                },
                CTAI_OK
            );
            let mut hdr_ptr = 0usize;
            let mut hdr_len = 0usize;
            // SAFETY: Valid output slots.
            assert_eq!(
                unsafe { ctai_wasm_merkle_batch_header(batch_h, &mut hdr_ptr, &mut hdr_len) },
                CTAI_OK
            );
            // SAFETY: Buffer allocated by `ctai_wasm_merkle_batch_header`.
            let hdr_wire = unsafe { take_buf(hdr_ptr, hdr_len) };

            let mut root_h = 0u32;
            // SAFETY: Valid slices and output slot.
            assert_eq!(
                unsafe {
                    ctai_wasm_merkle_verify_header(
                        suite_id,
                        preset,
                        2,
                        0,
                        fx.vk.as_ptr(),
                        fx.vk.len(),
                        hdr_wire.as_ptr(),
                        hdr_wire.len(),
                        aad.as_ptr(),
                        aad.len(),
                        &mut root_h,
                    )
                },
                CTAI_ERR_POLICY_VIOLATION
            );

            assert_eq!(ctai_wasm_merkle_batch_free(batch_h), CTAI_OK);
            ctai_wasm_kem_key_free(dk_h);
            ctai_wasm_sig_key_free(sk_h);
        };

        // 1. PRODUCTION_V1_SOVEREIGN (6): accepts ONLY 0x0102 on 0x01-0x04; rejects all others & 0x05/0x07
        for fx in &fixtures {
            if fx.suite_id == 0x0102 {
                verify_v1_accepts_core_ops(PROD_V1_SOVEREIGN, fx);
                verify_v1_rejects_v03_ops(PROD_V1_SOVEREIGN, fx, 0);
            } else {
                verify_v1_rejects_suite(PROD_V1_SOVEREIGN, fx);
            }
        }

        // 2. PRODUCTION_V1_COMPACT (7): accepts ONLY 0x0201 on 0x01-0x04; rejects all others & 0x05/0x07
        for fx in &fixtures {
            if fx.suite_id == 0x0201 {
                verify_v1_accepts_core_ops(PROD_V1_COMPACT, fx);
                verify_v1_rejects_v03_ops(PROD_V1_COMPACT, fx, 2);
            } else {
                verify_v1_rejects_suite(PROD_V1_COMPACT, fx);
            }
        }

        // 3. PRODUCTION_V1_ANY (8): accepts ONLY {0x0102, 0x0201} on 0x01-0x04; rejects all others & 0x05/0x07
        for fx in &fixtures {
            if fx.suite_id == 0x0102 {
                verify_v1_accepts_core_ops(PROD_V1_ANY, fx);
                verify_v1_rejects_v03_ops(PROD_V1_ANY, fx, 0);
            } else if fx.suite_id == 0x0201 {
                verify_v1_accepts_core_ops(PROD_V1_ANY, fx);
                verify_v1_rejects_v03_ops(PROD_V1_ANY, fx, 2);
            } else {
                verify_v1_rejects_suite(PROD_V1_ANY, fx);
            }
        }
    }

    #[test]
    #[allow(unsafe_code)]
    fn wasm_drbg_v1_vs_fast_isolation() {
        // Compile-time type assertions: v1.0 uses CtaiDrbg, v0.3 uses CtaiFastDrbg,
        // and OwnedStreamSealer embeds CtaiDrbg<WasmEntropy>.
        fn assert_v1_drbg(_: &mut CtaiDrbg<WasmEntropy>) {}
        fn assert_fast_drbg(_: &mut CtaiFastDrbg<WasmEntropy>) {}
        fn _assert_owned_sealer_rng_type(s: &OwnedStreamSealer<CtaiSovereignMaxFrodo>) {
            let _: &CtaiDrbg<WasmEntropy> = &s.rng;
        }
        let _ = _assert_owned_sealer_rng_type;

        // Fresh thread 1: exercise every v1.0 RNG entrypoint and verify WASM_FAST_DRBG stays None.
        let v1_thread = std::thread::spawn(|| {
            assert!(WASM_V1_DRBG.with(|c| c.borrow().is_none()));
            assert!(WASM_FAST_DRBG.with(|c| c.borrow().is_none()));

            let suite_id = 0x0201u16;
            let preset = 7u32; // PRODUCTION_V1_COMPACT
            let pt = b"v1-drbg-isolation-payload";
            let aad = b"v1-drbg-isolation-aad";

            let mut kem_seed = [0u8; 64];
            let mut ek_ptr = 0usize;
            let mut ek_len = 0usize;
            // SAFETY: Valid stack buffers and output slots.
            assert_eq!(
                unsafe {
                    ctai_wasm_kem_keygen(
                        suite_id,
                        1,
                        kem_seed.as_mut_ptr(),
                        &mut ek_ptr,
                        &mut ek_len,
                    )
                },
                CTAI_OK
            );
            // SAFETY: Buffer allocated by `ctai_wasm_kem_keygen`.
            let ek = unsafe { take_buf(ek_ptr, ek_len) };

            let mut sig_seed = [0u8; 64];
            let mut vk_ptr = 0usize;
            let mut vk_len = 0usize;
            // SAFETY: Valid stack buffers and output slots.
            assert_eq!(
                unsafe {
                    ctai_wasm_sig_keygen(
                        suite_id,
                        1,
                        sig_seed.as_mut_ptr(),
                        &mut vk_ptr,
                        &mut vk_len,
                    )
                },
                CTAI_OK
            );
            // SAFETY: Buffer allocated by `ctai_wasm_sig_keygen`.
            let _vk = unsafe { take_buf(vk_ptr, vk_len) };

            let mut sk_h = 0u32;
            // SAFETY: Valid seed and output slot.
            assert_eq!(
                unsafe { ctai_wasm_sig_key_prepare(suite_id, sig_seed.as_ptr(), 1, &mut sk_h) },
                CTAI_OK
            );

            let mut out_ptr = 0usize;
            let mut out_len = 0usize;
            // SAFETY: Valid slices and output slots.
            assert_eq!(
                unsafe {
                    ctai_wasm_seal(
                        suite_id,
                        preset,
                        1,
                        1,
                        ek.as_ptr(),
                        ek.len(),
                        sig_seed.as_ptr(),
                        1,
                        pt.as_ptr(),
                        pt.len(),
                        aad.as_ptr(),
                        aad.len(),
                        &mut out_ptr,
                        &mut out_len,
                    )
                },
                CTAI_OK
            );
            // SAFETY: Buffer allocated by `ctai_wasm_seal`.
            let _ = unsafe { take_buf(out_ptr, out_len) };

            // SAFETY: Valid handle, slices, and output slots.
            assert_eq!(
                unsafe {
                    ctai_wasm_seal_prepared(
                        sk_h,
                        preset,
                        1,
                        1,
                        ek.as_ptr(),
                        ek.len(),
                        pt.as_ptr(),
                        pt.len(),
                        aad.as_ptr(),
                        aad.len(),
                        &mut out_ptr,
                        &mut out_len,
                    )
                },
                CTAI_OK
            );
            // SAFETY: Buffer allocated by `ctai_wasm_seal_prepared`.
            let _ = unsafe { take_buf(out_ptr, out_len) };

            let packed = pack_eks(&[&ek]);
            // SAFETY: Valid slices and output slots.
            assert_eq!(
                unsafe {
                    ctai_wasm_multi_seal(
                        suite_id,
                        preset,
                        1,
                        1,
                        packed.as_ptr(),
                        packed.len(),
                        0,
                        sig_seed.as_ptr(),
                        1,
                        pt.as_ptr(),
                        pt.len(),
                        aad.as_ptr(),
                        aad.len(),
                        &mut out_ptr,
                        &mut out_len,
                    )
                },
                CTAI_OK
            );
            // SAFETY: Buffer allocated by `ctai_wasm_multi_seal`.
            let _ = unsafe { take_buf(out_ptr, out_len) };

            // SAFETY: Valid handle, slices, and output slots.
            assert_eq!(
                unsafe {
                    ctai_wasm_multi_seal_prepared(
                        sk_h,
                        preset,
                        1,
                        1,
                        packed.as_ptr(),
                        packed.len(),
                        0,
                        pt.as_ptr(),
                        pt.len(),
                        aad.as_ptr(),
                        aad.len(),
                        &mut out_ptr,
                        &mut out_len,
                    )
                },
                CTAI_OK
            );
            // SAFETY: Buffer allocated by `ctai_wasm_multi_seal_prepared`.
            let _ = unsafe { take_buf(out_ptr, out_len) };

            // SAFETY: Valid slices and output slots.
            assert_eq!(
                unsafe {
                    ctai_wasm_sign(
                        suite_id,
                        preset,
                        1,
                        sig_seed.as_ptr(),
                        1,
                        pt.as_ptr(),
                        pt.len(),
                        aad.as_ptr(),
                        aad.len(),
                        0,
                        &mut out_ptr,
                        &mut out_len,
                    )
                },
                CTAI_OK
            );
            // SAFETY: Buffer allocated by `ctai_wasm_sign`.
            let _ = unsafe { take_buf(out_ptr, out_len) };

            // SAFETY: Valid handle, slices, and output slots.
            assert_eq!(
                unsafe {
                    ctai_wasm_sign_prepared(
                        sk_h,
                        preset,
                        1,
                        0,
                        pt.as_ptr(),
                        pt.len(),
                        aad.as_ptr(),
                        aad.len(),
                        0,
                        &mut out_ptr,
                        &mut out_len,
                    )
                },
                CTAI_OK
            );
            // SAFETY: Buffer allocated by `ctai_wasm_sign_prepared`.
            let _ = unsafe { take_buf(out_ptr, out_len) };

            let mut st = CTAI_ERR_INTERNAL_PANIC;
            // SAFETY: Valid slices and output status slot.
            let sealer_h = unsafe {
                ctai_wasm_stream_sealer_new(
                    suite_id,
                    preset,
                    1,
                    0,
                    ek.as_ptr(),
                    ek.len(),
                    aad.as_ptr(),
                    aad.len(),
                    &mut st,
                )
            };
            assert_eq!(st, CTAI_OK);
            assert_ne!(sealer_h, 0);
            // SAFETY: Valid handle, slice, and output slots.
            assert_eq!(
                unsafe {
                    ctai_wasm_stream_sealer_seal_chunk(
                        sealer_h,
                        pt.as_ptr(),
                        pt.len(),
                        1,
                        &mut out_ptr,
                        &mut out_len,
                    )
                },
                CTAI_OK
            );
            // SAFETY: Buffer allocated by `ctai_wasm_stream_sealer_seal_chunk`.
            let _ = unsafe { take_buf(out_ptr, out_len) };
            ctai_wasm_stream_sealer_free(sealer_h);
            ctai_wasm_sig_key_free(sk_h);

            assert_eq!(
                with_v1_drbg(|rng| {
                    assert_v1_drbg(rng);
                    Ok(())
                }),
                Ok(())
            );
            assert!(WASM_V1_DRBG.with(|c| c.borrow().is_some()));
            assert!(WASM_FAST_DRBG.with(|c| c.borrow().is_none()));
        });
        assert!(v1_thread.join().is_ok());

        // Prepare keys on main thread so thread 2 only executes v0.3 high-frequency RNG paths.
        let suite_id = 0x0201u16;
        let mut kem_seed = [0u8; 64];
        let mut ek_ptr = 0usize;
        let mut ek_len = 0usize;
        // SAFETY: Valid stack buffers and output slots.
        assert_eq!(
            unsafe {
                ctai_wasm_kem_keygen(suite_id, 1, kem_seed.as_mut_ptr(), &mut ek_ptr, &mut ek_len)
            },
            CTAI_OK
        );
        // SAFETY: Buffer allocated by `ctai_wasm_kem_keygen`.
        let ek = unsafe { take_buf(ek_ptr, ek_len) };

        let mut sig_seed = [0u8; 64];
        let mut vk_ptr = 0usize;
        let mut vk_len = 0usize;
        // SAFETY: Valid stack buffers and output slots.
        assert_eq!(
            unsafe {
                ctai_wasm_sig_keygen(suite_id, 1, sig_seed.as_mut_ptr(), &mut vk_ptr, &mut vk_len)
            },
            CTAI_OK
        );
        // SAFETY: Buffer allocated by `ctai_wasm_sig_keygen`.
        let _vk = unsafe { take_buf(vk_ptr, vk_len) };

        let mut dk_h = 0u32;
        let mut sk_h = 0u32;
        // SAFETY: Valid seeds and output slots.
        assert_eq!(
            unsafe { ctai_wasm_kem_key_expand(suite_id, kem_seed.as_ptr(), 1, &mut dk_h) },
            CTAI_OK
        );
        // SAFETY: Valid seed and output slot.
        assert_eq!(
            unsafe { ctai_wasm_sig_key_prepare(suite_id, sig_seed.as_ptr(), 1, &mut sk_h) },
            CTAI_OK
        );

        // Fresh thread 2: exercise every v0.3 high-frequency RNG entrypoint and verify WASM_V1_DRBG stays None.
        let fast_thread = std::thread::spawn(move || {
            assert!(WASM_V1_DRBG.with(|c| c.borrow().is_none()));
            assert!(WASM_FAST_DRBG.with(|c| c.borrow().is_none()));

            let aad = b"v03-fast-drbg-aad";
            let mut pend_h = 0u32;
            let mut ch_ptr = 0usize;
            let mut ch_len = 0usize;
            // SAFETY: Valid slices and output slots.
            assert_eq!(
                unsafe {
                    ctai_wasm_session_initiate(
                        suite_id,
                        2,
                        1,
                        0,
                        ek.as_ptr(),
                        ek.len(),
                        aad.as_ptr(),
                        aad.len(),
                        &mut pend_h,
                        &mut ch_ptr,
                        &mut ch_len,
                    )
                },
                CTAI_OK
            );
            // SAFETY: Buffer allocated by `ctai_wasm_session_initiate`.
            let client_hello = unsafe { take_buf(ch_ptr, ch_len) };

            let mut resp_h = 0u32;
            let mut sh_ptr = 0usize;
            let mut sh_len = 0usize;
            // SAFETY: Valid handle, slices, and output slots.
            assert_eq!(
                unsafe {
                    ctai_wasm_session_accept_expanded(
                        suite_id,
                        2,
                        1,
                        0,
                        dk_h,
                        client_hello.as_ptr(),
                        client_hello.len(),
                        aad.as_ptr(),
                        aad.len(),
                        &mut resp_h,
                        &mut sh_ptr,
                        &mut sh_len,
                    )
                },
                CTAI_OK
            );
            // SAFETY: Buffer allocated by `ctai_wasm_session_accept_expanded`.
            let server_hello = unsafe { take_buf(sh_ptr, sh_len) };

            let mut init_h = 0u32;
            // SAFETY: Valid handle, slice, and output slot.
            assert_eq!(
                unsafe {
                    ctai_wasm_session_finish_initiator(
                        pend_h,
                        server_hello.as_ptr(),
                        server_hello.len(),
                        &mut init_h,
                    )
                },
                CTAI_OK
            );

            let mut rk_h = 0u32;
            let mut rk_ptr = 0usize;
            let mut rk_len = 0usize;
            // SAFETY: Valid handle, slice, and output slots.
            assert_eq!(
                unsafe {
                    ctai_wasm_session_initiate_pq_rekey(
                        init_h,
                        2,
                        1,
                        0,
                        ek.as_ptr(),
                        ek.len(),
                        &mut rk_h,
                        &mut rk_ptr,
                        &mut rk_len,
                    )
                },
                CTAI_OK
            );
            // SAFETY: Buffer allocated by `ctai_wasm_session_initiate_pq_rekey`.
            let _ = unsafe { take_buf(rk_ptr, rk_len) };

            let leaf = b"v03-merkle-leaf";
            let ptrs = [leaf.as_ptr() as usize];
            let lens = [leaf.len()];
            let mut batch_h = 0u32;
            // SAFETY: Valid handle, descriptor arrays, and output slot.
            assert_eq!(
                unsafe {
                    ctai_wasm_merkle_sign_batch_prepared(
                        suite_id,
                        2,
                        1,
                        0,
                        sk_h,
                        ptrs.as_ptr(),
                        lens.as_ptr(),
                        1,
                        aad.as_ptr(),
                        aad.len(),
                        &mut batch_h,
                    )
                },
                CTAI_OK
            );

            assert_eq!(ctai_wasm_merkle_batch_free(batch_h), CTAI_OK);
            assert_eq!(ctai_wasm_session_pending_rekey_free(rk_h), CTAI_OK);
            assert_eq!(ctai_wasm_session_channel_free(init_h), CTAI_OK);
            assert_eq!(ctai_wasm_session_channel_free(resp_h), CTAI_OK);

            assert_eq!(
                with_fast_drbg(|rng| {
                    assert_fast_drbg(rng);
                    Ok(())
                }),
                Ok(())
            );
            assert!(WASM_FAST_DRBG.with(|c| c.borrow().is_some()));
            assert!(WASM_V1_DRBG.with(|c| c.borrow().is_none()));
        });
        assert!(fast_thread.join().is_ok());

        ctai_wasm_kem_key_free(dk_h);
        ctai_wasm_sig_key_free(sk_h);
    }

    fn pack_ctx_entries(entries: &[(&[u8], &[u8])]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&(entries.len() as u32).to_be_bytes());
        for &(k, v) in entries {
            out.extend_from_slice(&(k.len() as u16).to_be_bytes());
            out.extend_from_slice(k);
            out.extend_from_slice(&(v.len() as u32).to_be_bytes());
            out.extend_from_slice(v);
        }
        out
    }

    #[allow(unsafe_code)]
    fn encode_standard_object_ctx(tenant: &[u8]) -> Vec<u8> {
        let blob = pack_ctx_entries(&[
            (b"tenant", tenant),
            (b"application", b"billing-wasm"),
            (b"purpose", b"object-seal"),
            (b"record_type", b"invoice"),
            (b"object_id", b"obj-001"),
            (b"policy_version", b"2026.1"),
        ]);
        let mut ptr = 0usize;
        let mut len = 0usize;
        // SAFETY: Valid input blob and writable output slots.
        let rc = unsafe {
            ctai_wasm_context_encode_canonical(
                CTAI_CTX_SCHEMA_STANDARD_OBJECT_V1,
                1,
                blob.as_ptr(),
                blob.len(),
                &mut ptr,
                &mut len,
            )
        };
        assert_eq!(rc, CTAI_OK);
        // SAFETY: Buffer allocated by `ctai_wasm_context_encode_canonical`.
        unsafe { take_buf(ptr, len) }
    }

    #[test]
    #[allow(unsafe_code)]
    fn m2_context_encode_canonical_schemas_parity_and_rejections() {
        // 1. STANDARD_OBJECT_V1 parity with ExpectedContext::to_canonical_aad & order independence
        let blob_a = pack_ctx_entries(&[
            (b"tenant", b"acme"),
            (b"application", b"vault"),
            (b"purpose", b"backup"),
            (b"record_type", b"snapshot"),
            (b"object_id", b"snap-1"),
            (b"policy_version", b"v1"),
            (b"region", b"eu-west-1"),
        ]);
        let blob_b = pack_ctx_entries(&[
            (b"region", b"eu-west-1"),
            (b"policy_version", b"v1"),
            (b"object_id", b"snap-1"),
            (b"record_type", b"snapshot"),
            (b"purpose", b"backup"),
            (b"application", b"vault"),
            (b"tenant", b"acme"),
        ]);

        let mut ptr_a = 0usize;
        let mut len_a = 0usize;
        // SAFETY: Valid blob and output slots.
        assert_eq!(
            unsafe {
                ctai_wasm_context_encode_canonical(
                    CTAI_CTX_SCHEMA_STANDARD_OBJECT_V1,
                    1,
                    blob_a.as_ptr(),
                    blob_a.len(),
                    &mut ptr_a,
                    &mut len_a,
                )
            },
            CTAI_OK
        );
        // SAFETY: Buffer allocated by `ctai_wasm_context_encode_canonical`.
        let aad_a = unsafe { take_buf(ptr_a, len_a) };

        let mut ptr_b = 0usize;
        let mut len_b = 0usize;
        // SAFETY: Valid blob and output slots.
        assert_eq!(
            unsafe {
                ctai_wasm_context_encode_canonical(
                    CTAI_CTX_SCHEMA_STANDARD_OBJECT_V1,
                    1,
                    blob_b.as_ptr(),
                    blob_b.len(),
                    &mut ptr_b,
                    &mut len_b,
                )
            },
            CTAI_OK
        );
        // SAFETY: Buffer allocated by `ctai_wasm_context_encode_canonical`.
        let aad_b = unsafe { take_buf(ptr_b, len_b) };
        assert_eq!(aad_a, aad_b);

        let schema_obj = RequiredContextSchema::standard_object_v1();
        let rust_ctx = ExpectedContext::builder(&schema_obj)
            .set("tenant", b"acme")
            .set("application", b"vault")
            .set("purpose", b"backup")
            .set("record_type", b"snapshot")
            .set("object_id", b"snap-1")
            .set("policy_version", b"v1")
            .set("region", b"eu-west-1")
            .build();
        assert!(rust_ctx.is_ok());
        if let Ok(ctx) = rust_ctx {
            let rust_aad = ctx.to_canonical_aad();
            assert_eq!(rust_aad.as_deref(), Ok(aad_a.as_slice()));
        }

        // 2. STANDARD_RPC_V1 with 8-byte BE i64 matches Rust ExpectedContextBuilder byte-for-byte
        let nb_be = 1_700_000_000i64.to_be_bytes();
        let exp_be = 1_700_000_600i64.to_be_bytes();
        let rpc_be_blob = pack_ctx_entries(&[
            (b"tenant", b"acme"),
            (b"application", b"rpc"),
            (b"purpose", b"cmd"),
            (b"record_type", b"frame"),
            (b"object_id", b"req-1"),
            (b"policy_version", b"v1"),
            (b"message_id", b"msg-1"),
            (b"not_before_unix", &nb_be),
            (b"expires_at_unix", &exp_be),
        ]);
        let mut p = 0usize;
        let mut l = 0usize;
        // SAFETY: Valid blob and output slots.
        assert_eq!(
            unsafe {
                ctai_wasm_context_encode_canonical(
                    CTAI_CTX_SCHEMA_STANDARD_RPC_V1,
                    1,
                    rpc_be_blob.as_ptr(),
                    rpc_be_blob.len(),
                    &mut p,
                    &mut l,
                )
            },
            CTAI_OK
        );
        // SAFETY: Buffer allocated by `ctai_wasm_context_encode_canonical`.
        let rpc_be_aad = unsafe { take_buf(p, l) };

        let schema_rpc = RequiredContextSchema::standard_rpc_v1();
        let rust_rpc = ExpectedContext::builder(&schema_rpc)
            .set("tenant", b"acme")
            .set("application", b"rpc")
            .set("purpose", b"cmd")
            .set("record_type", b"frame")
            .set("object_id", b"req-1")
            .set("policy_version", b"v1")
            .set("message_id", b"msg-1")
            .not_before_unix_s(1_700_000_000)
            .expires_at_unix_s(1_700_000_600)
            .build();
        assert!(rust_rpc.is_ok());
        if let Ok(ctx) = rust_rpc {
            assert_eq!(ctx.to_canonical_aad().as_deref(), Ok(rpc_be_aad.as_slice()));
        }

        // 3. STANDARD_RPC_V1 with ASCII decimal timestamps (including 8-digit ASCII edge case)
        let rpc_ascii_blob = pack_ctx_entries(&[
            (b"tenant", b"acme"),
            (b"application", b"rpc"),
            (b"purpose", b"cmd"),
            (b"record_type", b"frame"),
            (b"object_id", b"req-2"),
            (b"policy_version", b"v1"),
            (b"message_id", b"msg-2"),
            (b"not_before_unix", b"10000001"),
            (b"expires_at_unix", b"100000000"),
        ]);
        // SAFETY: Valid blob and output slots.
        assert_eq!(
            unsafe {
                ctai_wasm_context_encode_canonical(
                    CTAI_CTX_SCHEMA_STANDARD_RPC_V1,
                    1,
                    rpc_ascii_blob.as_ptr(),
                    rpc_ascii_blob.len(),
                    &mut p,
                    &mut l,
                )
            },
            CTAI_OK
        );
        // SAFETY: Buffer allocated by `ctai_wasm_context_encode_canonical`.
        let rpc_ascii_aad = unsafe { take_buf(p, l) };
        let parsed_rpc_ascii = ExpectedContext::from_canonical_aad(&rpc_ascii_aad);
        assert!(parsed_rpc_ascii.is_ok());
        if let Ok(ctx) = parsed_rpc_ascii {
            assert_eq!(ctx.not_before_unix_s(), Some(10_000_001));
            assert_eq!(ctx.expires_at_unix_s(), Some(100_000_000));
            assert_eq!(
                ctx.get("not_before_unix"),
                Some(10_000_001i64.to_be_bytes().as_slice())
            );
            assert_eq!(
                ctx.get("expires_at_unix"),
                Some(100_000_000i64.to_be_bytes().as_slice())
            );
        }
        let rust_rpc_norm = ExpectedContext::builder(&schema_rpc)
            .set("tenant", b"acme")
            .set("application", b"rpc")
            .set("purpose", b"cmd")
            .set("record_type", b"frame")
            .set("object_id", b"req-2")
            .set("policy_version", b"v1")
            .set("message_id", b"msg-2")
            .not_before_unix_s(10_000_001)
            .expires_at_unix_s(100_000_000)
            .build();
        assert!(rust_rpc_norm.is_ok());
        if let Ok(ctx) = rust_rpc_norm {
            assert_eq!(
                ctx.to_canonical_aad().as_deref(),
                Ok(rpc_ascii_aad.as_slice())
            );
        }

        // Non-RPC schemas also reject malformed timestamp values
        let obj_bad_ts = pack_ctx_entries(&[
            (b"tenant", b"acme"),
            (b"application", b"vault"),
            (b"purpose", b"backup"),
            (b"record_type", b"snapshot"),
            (b"object_id", b"snap-1"),
            (b"policy_version", b"v1"),
            (b"expires_at_unix", b"bad-ts"),
        ]);
        // SAFETY: Valid blob and output slots.
        assert_eq!(
            unsafe {
                ctai_wasm_context_encode_canonical(
                    CTAI_CTX_SCHEMA_STANDARD_OBJECT_V1,
                    1,
                    obj_bad_ts.as_ptr(),
                    obj_bad_ts.len(),
                    &mut p,
                    &mut l,
                )
            },
            CTAI_ERR_POLICY_VIOLATION
        );
        let custom_bad_ts =
            pack_ctx_entries(&[(b"custom_key", b"val"), (b"not_before_unix", b"bad-ts")]);
        // SAFETY: Valid blob and output slots.
        assert_eq!(
            unsafe {
                ctai_wasm_context_encode_canonical(
                    CTAI_CTX_SCHEMA_CUSTOM,
                    1,
                    custom_bad_ts.as_ptr(),
                    custom_bad_ts.len(),
                    &mut p,
                    &mut l,
                )
            },
            CTAI_ERR_POLICY_VIOLATION
        );

        // 4. STANDARD_RPC_V1 rejects not_before > expires_at (ASCII & BE) and non-numeric expiry
        let rpc_inverted_ascii = pack_ctx_entries(&[
            (b"tenant", b"acme"),
            (b"application", b"rpc"),
            (b"purpose", b"cmd"),
            (b"record_type", b"frame"),
            (b"object_id", b"req-3"),
            (b"policy_version", b"v1"),
            (b"message_id", b"msg-3"),
            (b"not_before_unix", b"1700000900"),
            (b"expires_at_unix", b"1700000100"),
        ]);
        // SAFETY: Valid blob and output slots.
        assert_eq!(
            unsafe {
                ctai_wasm_context_encode_canonical(
                    CTAI_CTX_SCHEMA_STANDARD_RPC_V1,
                    1,
                    rpc_inverted_ascii.as_ptr(),
                    rpc_inverted_ascii.len(),
                    &mut p,
                    &mut l,
                )
            },
            CTAI_ERR_POLICY_VIOLATION
        );

        let rpc_bad_exp = pack_ctx_entries(&[
            (b"tenant", b"acme"),
            (b"application", b"rpc"),
            (b"purpose", b"cmd"),
            (b"record_type", b"frame"),
            (b"object_id", b"req-4"),
            (b"policy_version", b"v1"),
            (b"message_id", b"msg-4"),
            (b"expires_at_unix", b"not-a-timestamp"),
        ]);
        // SAFETY: Valid blob and output slots.
        assert_eq!(
            unsafe {
                ctai_wasm_context_encode_canonical(
                    CTAI_CTX_SCHEMA_STANDARD_RPC_V1,
                    1,
                    rpc_bad_exp.as_ptr(),
                    rpc_bad_exp.len(),
                    &mut p,
                    &mut l,
                )
            },
            CTAI_ERR_POLICY_VIOLATION
        );

        // 5. CUSTOM schema succeeds for schema_version >= 1 and count > 0, rejects version 0 / count 0
        let custom_blob = pack_ctx_entries(&[(b"custom_key", b"custom_val")]);
        // SAFETY: Valid blob and output slots.
        assert_eq!(
            unsafe {
                ctai_wasm_context_encode_canonical(
                    CTAI_CTX_SCHEMA_CUSTOM,
                    2,
                    custom_blob.as_ptr(),
                    custom_blob.len(),
                    &mut p,
                    &mut l,
                )
            },
            CTAI_OK
        );
        // SAFETY: Buffer allocated by `ctai_wasm_context_encode_canonical`.
        let custom_aad = unsafe { take_buf(p, l) };
        let parsed_custom = ExpectedContext::from_canonical_aad(&custom_aad);
        assert!(parsed_custom.is_ok());
        if let Ok(ctx) = parsed_custom {
            assert_eq!(ctx.schema_version(), 2);
            assert_eq!(ctx.get("custom_key"), Some(b"custom_val".as_slice()));
        }

        // SAFETY: Valid blob and output slots.
        assert_eq!(
            unsafe {
                ctai_wasm_context_encode_canonical(
                    CTAI_CTX_SCHEMA_CUSTOM,
                    0,
                    custom_blob.as_ptr(),
                    custom_blob.len(),
                    &mut p,
                    &mut l,
                )
            },
            CTAI_ERR_POLICY_VIOLATION
        );

        let empty_entries = pack_ctx_entries(&[]);
        // SAFETY: Valid blob and output slots.
        assert_eq!(
            unsafe {
                ctai_wasm_context_encode_canonical(
                    CTAI_CTX_SCHEMA_CUSTOM,
                    1,
                    empty_entries.as_ptr(),
                    empty_entries.len(),
                    &mut p,
                    &mut l,
                )
            },
            CTAI_ERR_POLICY_VIOLATION
        );

        // 6. Rejects duplicate keys, missing required key, empty key/value, invalid UTF-8, trailing bytes
        let dup_blob = pack_ctx_entries(&[(b"k", b"1"), (b"k", b"2")]);
        // SAFETY: Valid blob and output slots.
        assert_eq!(
            unsafe {
                ctai_wasm_context_encode_canonical(
                    CTAI_CTX_SCHEMA_CUSTOM,
                    1,
                    dup_blob.as_ptr(),
                    dup_blob.len(),
                    &mut p,
                    &mut l,
                )
            },
            CTAI_ERR_POLICY_VIOLATION
        );

        let missing_req = pack_ctx_entries(&[(b"tenant", b"acme"), (b"application", b"vault")]);
        // SAFETY: Valid blob and output slots.
        assert_eq!(
            unsafe {
                ctai_wasm_context_encode_canonical(
                    CTAI_CTX_SCHEMA_STANDARD_OBJECT_V1,
                    1,
                    missing_req.as_ptr(),
                    missing_req.len(),
                    &mut p,
                    &mut l,
                )
            },
            CTAI_ERR_POLICY_VIOLATION
        );

        let empty_key = pack_ctx_entries(&[(b"", b"val")]);
        // SAFETY: Valid blob and output slots.
        assert_eq!(
            unsafe {
                ctai_wasm_context_encode_canonical(
                    CTAI_CTX_SCHEMA_CUSTOM,
                    1,
                    empty_key.as_ptr(),
                    empty_key.len(),
                    &mut p,
                    &mut l,
                )
            },
            CTAI_ERR_POLICY_VIOLATION
        );

        let empty_val = pack_ctx_entries(&[(b"k", b"")]);
        // SAFETY: Valid blob and output slots.
        assert_eq!(
            unsafe {
                ctai_wasm_context_encode_canonical(
                    CTAI_CTX_SCHEMA_CUSTOM,
                    1,
                    empty_val.as_ptr(),
                    empty_val.len(),
                    &mut p,
                    &mut l,
                )
            },
            CTAI_ERR_POLICY_VIOLATION
        );

        let bad_utf8 = pack_ctx_entries(&[(b"\xff\xfe", b"val")]);
        // SAFETY: Valid blob and output slots.
        assert_eq!(
            unsafe {
                ctai_wasm_context_encode_canonical(
                    CTAI_CTX_SCHEMA_CUSTOM,
                    1,
                    bad_utf8.as_ptr(),
                    bad_utf8.len(),
                    &mut p,
                    &mut l,
                )
            },
            CTAI_ERR_MALFORMED_HEADER
        );

        let mut trailing = custom_blob;
        trailing.push(0x99);
        // SAFETY: Valid blob and output slots.
        assert_eq!(
            unsafe {
                ctai_wasm_context_encode_canonical(
                    CTAI_CTX_SCHEMA_CUSTOM,
                    1,
                    trailing.as_ptr(),
                    trailing.len(),
                    &mut p,
                    &mut l,
                )
            },
            CTAI_ERR_MALFORMED_HEADER
        );

        // SAFETY: Null blob pointer test.
        assert_eq!(
            unsafe {
                ctai_wasm_context_encode_canonical(
                    CTAI_CTX_SCHEMA_CUSTOM,
                    1,
                    core::ptr::null(),
                    0,
                    &mut p,
                    &mut l,
                )
            },
            CTAI_ERR_NULL_POINTER
        );
    }

    #[test]
    #[allow(unsafe_code)]
    fn m2_authenticated_object_prepared_expanded_receipt_and_negative_cases() {
        for (suite_id, policy_preset) in [(0x0102u16, 6u32), (0x0201u16, 7u32)] {
            let mut recip_seed = [0u8; SEED_BYTES];
            let mut ek_ptr = 0usize;
            let mut ek_len = 0usize;
            // SAFETY: Valid seed buffer and output slots.
            assert_eq!(
                unsafe {
                    ctai_wasm_kem_keygen(
                        suite_id,
                        2,
                        recip_seed.as_mut_ptr(),
                        &mut ek_ptr,
                        &mut ek_len,
                    )
                },
                CTAI_OK
            );
            // SAFETY: Buffer allocated by `ctai_wasm_kem_keygen`.
            let recip_ek = unsafe { take_buf(ek_ptr, ek_len) };

            let mut other_recip_seed = [0u8; SEED_BYTES];
            let mut other_ek_ptr = 0usize;
            let mut other_ek_len = 0usize;
            // SAFETY: Valid seed buffer and output slots.
            assert_eq!(
                unsafe {
                    ctai_wasm_kem_keygen(
                        suite_id,
                        2,
                        other_recip_seed.as_mut_ptr(),
                        &mut other_ek_ptr,
                        &mut other_ek_len,
                    )
                },
                CTAI_OK
            );
            // SAFETY: Buffer allocated by `ctai_wasm_kem_keygen`.
            let other_recip_ek = unsafe { take_buf(other_ek_ptr, other_ek_len) };

            let mut sender_seed = [0u8; SEED_BYTES];
            let mut vk_ptr = 0usize;
            let mut vk_len = 0usize;
            // SAFETY: Valid seed buffer and output slots.
            assert_eq!(
                unsafe {
                    ctai_wasm_sig_keygen(
                        suite_id,
                        2,
                        sender_seed.as_mut_ptr(),
                        &mut vk_ptr,
                        &mut vk_len,
                    )
                },
                CTAI_OK
            );
            // SAFETY: Buffer allocated by `ctai_wasm_sig_keygen`.
            let sender_vk = unsafe { take_buf(vk_ptr, vk_len) };

            let mut other_seed = [0u8; SEED_BYTES];
            let mut other_vk_ptr = 0usize;
            let mut other_vk_len = 0usize;
            // SAFETY: Valid seed buffer and output slots.
            assert_eq!(
                unsafe {
                    ctai_wasm_sig_keygen(
                        suite_id,
                        2,
                        other_seed.as_mut_ptr(),
                        &mut other_vk_ptr,
                        &mut other_vk_len,
                    )
                },
                CTAI_OK
            );
            // SAFETY: Buffer allocated by `ctai_wasm_sig_keygen`.
            let other_vk = unsafe { take_buf(other_vk_ptr, other_vk_len) };

            let mut dk_h = 0u32;
            let mut sig_h = 0u32;
            // SAFETY: Valid seeds and output slots.
            assert_eq!(
                unsafe { ctai_wasm_kem_key_expand(suite_id, recip_seed.as_ptr(), 2, &mut dk_h) },
                CTAI_OK
            );
            // SAFETY: Valid seed and output slot.
            assert_eq!(
                unsafe { ctai_wasm_sig_key_prepare(suite_id, sender_seed.as_ptr(), 2, &mut sig_h) },
                CTAI_OK
            );

            let ctx_alpha = encode_standard_object_ctx(b"tenant-alpha");
            let ctx_beta = encode_standard_object_ctx(b"tenant-beta");
            let raw_aad = b"non-canonical-raw-aad";
            let pt = b"authenticated-m2-wasm-payload";

            // Raw non-canonical AAD rejected on seal
            let mut env_ptr = 0usize;
            let mut env_len = 0usize;
            // SAFETY: Valid slices and output slots.
            assert_eq!(
                unsafe {
                    ctai_wasm_seal_authenticated_object_prepared(
                        suite_id,
                        policy_preset,
                        2,
                        recip_ek.as_ptr(),
                        recip_ek.len(),
                        sig_h,
                        pt.as_ptr(),
                        pt.len(),
                        raw_aad.as_ptr(),
                        raw_aad.len(),
                        &mut env_ptr,
                        &mut env_len,
                    )
                },
                CTAI_ERR_MALFORMED_HEADER
            );

            // Seal authenticated object with canonical context
            // SAFETY: Valid slices and output slots.
            assert_eq!(
                unsafe {
                    ctai_wasm_seal_authenticated_object_prepared(
                        suite_id,
                        policy_preset,
                        2,
                        recip_ek.as_ptr(),
                        recip_ek.len(),
                        sig_h,
                        pt.as_ptr(),
                        pt.len(),
                        ctx_alpha.as_ptr(),
                        ctx_alpha.len(),
                        &mut env_ptr,
                        &mut env_len,
                    )
                },
                CTAI_OK
            );
            // SAFETY: Buffer allocated by `ctai_wasm_seal_authenticated_object_prepared`.
            let env = unsafe { take_buf(env_ptr, env_len) };

            // Open authenticated object
            let mut out_ptr = 0usize;
            let mut out_len = 0usize;
            // SAFETY: Valid handle, slices, and output slots.
            assert_eq!(
                unsafe {
                    ctai_wasm_open_authenticated_object_expanded(
                        suite_id,
                        policy_preset,
                        2,
                        dk_h,
                        sender_vk.as_ptr(),
                        sender_vk.len(),
                        env.as_ptr(),
                        env.len(),
                        ctx_alpha.as_ptr(),
                        ctx_alpha.len(),
                        &mut out_ptr,
                        &mut out_len,
                    )
                },
                CTAI_OK
            );
            // SAFETY: Buffer allocated by `ctai_wasm_open_authenticated_object_expanded`.
            let opened = unsafe { take_buf(out_ptr, out_len) };
            assert_eq!(opened.as_slice(), pt.as_slice());

            // Tenant swap rejected
            // SAFETY: Valid handle, slices, and output slots.
            assert_eq!(
                unsafe {
                    ctai_wasm_open_authenticated_object_expanded(
                        suite_id,
                        policy_preset,
                        2,
                        dk_h,
                        sender_vk.as_ptr(),
                        sender_vk.len(),
                        env.as_ptr(),
                        env.len(),
                        ctx_beta.as_ptr(),
                        ctx_beta.len(),
                        &mut out_ptr,
                        &mut out_len,
                    )
                },
                CTAI_ERR_AUTHENTICATION_FAILED
            );

            // Raw non-canonical AAD rejected on open
            // SAFETY: Valid handle, slices, and output slots.
            assert_eq!(
                unsafe {
                    ctai_wasm_open_authenticated_object_expanded(
                        suite_id,
                        policy_preset,
                        2,
                        dk_h,
                        sender_vk.as_ptr(),
                        sender_vk.len(),
                        env.as_ptr(),
                        env.len(),
                        raw_aad.as_ptr(),
                        raw_aad.len(),
                        &mut out_ptr,
                        &mut out_len,
                    )
                },
                CTAI_ERR_MALFORMED_HEADER
            );

            // Unsigned downgrade rejected with POLICY_VIOLATION
            let mut unsigned_ptr = 0usize;
            let mut unsigned_len = 0usize;
            // SAFETY: Valid slices and output slots.
            assert_eq!(
                unsafe {
                    ctai_wasm_seal(
                        suite_id,
                        policy_preset,
                        2,
                        0,
                        recip_ek.as_ptr(),
                        recip_ek.len(),
                        core::ptr::null(),
                        0,
                        pt.as_ptr(),
                        pt.len(),
                        ctx_alpha.as_ptr(),
                        ctx_alpha.len(),
                        &mut unsigned_ptr,
                        &mut unsigned_len,
                    )
                },
                CTAI_OK
            );
            // SAFETY: Buffer allocated by `ctai_wasm_seal`.
            let unsigned_env = unsafe { take_buf(unsigned_ptr, unsigned_len) };
            // SAFETY: Valid handle, slices, and output slots.
            assert_eq!(
                unsafe {
                    ctai_wasm_open_authenticated_object_expanded(
                        suite_id,
                        policy_preset,
                        2,
                        dk_h,
                        sender_vk.as_ptr(),
                        sender_vk.len(),
                        unsigned_env.as_ptr(),
                        unsigned_env.len(),
                        ctx_alpha.as_ptr(),
                        ctx_alpha.len(),
                        &mut out_ptr,
                        &mut out_len,
                    )
                },
                CTAI_ERR_POLICY_VIOLATION
            );

            // Open with receipt + third-party receipt verification (zero recipient key!)
            let mut pt_ptr = 0usize;
            let mut pt_len = 0usize;
            let mut rcpt_ptr = 0usize;
            let mut rcpt_len = 0usize;
            // SAFETY: Valid handle, slices, and distinct output slots.
            assert_eq!(
                unsafe {
                    ctai_wasm_open_authenticated_object_expanded_with_receipt(
                        suite_id,
                        policy_preset,
                        2,
                        dk_h,
                        sender_vk.as_ptr(),
                        sender_vk.len(),
                        env.as_ptr(),
                        env.len(),
                        ctx_alpha.as_ptr(),
                        ctx_alpha.len(),
                        &mut pt_ptr,
                        &mut pt_len,
                        &mut rcpt_ptr,
                        &mut rcpt_len,
                    )
                },
                CTAI_OK
            );
            // SAFETY: Buffers allocated by `ctai_wasm_open_authenticated_object_expanded_with_receipt`.
            let opened_pt = unsafe { take_buf(pt_ptr, pt_len) };
            let rcpt = unsafe { take_buf(rcpt_ptr, rcpt_len) };
            assert_eq!(opened_pt.as_slice(), pt.as_slice());
            assert!(!rcpt.is_empty());

            // Third-party verify succeeds with ONLY public sender_vk and expected recipient_ek
            // SAFETY: Valid slices.
            assert_eq!(
                unsafe {
                    ctai_wasm_verify_ste_receipt(
                        suite_id,
                        policy_preset,
                        2,
                        sender_vk.as_ptr(),
                        sender_vk.len(),
                        recip_ek.as_ptr(),
                        recip_ek.len(),
                        pt.as_ptr(),
                        pt.len(),
                        ctx_alpha.as_ptr(),
                        ctx_alpha.len(),
                        rcpt.as_ptr(),
                        rcpt.len(),
                    )
                },
                CTAI_OK
            );

            // Receipt verification rejects wrong recipient EK, null recipient EK, wrong sender VK,
            // tenant swap, tampered plaintext, and tampered receipt
            // SAFETY: Valid slices.
            assert_eq!(
                unsafe {
                    ctai_wasm_verify_ste_receipt(
                        suite_id,
                        policy_preset,
                        2,
                        sender_vk.as_ptr(),
                        sender_vk.len(),
                        other_recip_ek.as_ptr(),
                        other_recip_ek.len(),
                        pt.as_ptr(),
                        pt.len(),
                        ctx_alpha.as_ptr(),
                        ctx_alpha.len(),
                        rcpt.as_ptr(),
                        rcpt.len(),
                    )
                },
                CTAI_ERR_AUTHENTICATION_FAILED
            );
            // SAFETY: Valid slices with intentionally null expected_recipient_ek_ptr.
            assert_eq!(
                unsafe {
                    ctai_wasm_verify_ste_receipt(
                        suite_id,
                        policy_preset,
                        2,
                        sender_vk.as_ptr(),
                        sender_vk.len(),
                        core::ptr::null(),
                        0,
                        pt.as_ptr(),
                        pt.len(),
                        ctx_alpha.as_ptr(),
                        ctx_alpha.len(),
                        rcpt.as_ptr(),
                        rcpt.len(),
                    )
                },
                CTAI_ERR_NULL_POINTER
            );
            // SAFETY: Valid slices.
            assert_eq!(
                unsafe {
                    ctai_wasm_verify_ste_receipt(
                        suite_id,
                        policy_preset,
                        2,
                        other_vk.as_ptr(),
                        other_vk.len(),
                        recip_ek.as_ptr(),
                        recip_ek.len(),
                        pt.as_ptr(),
                        pt.len(),
                        ctx_alpha.as_ptr(),
                        ctx_alpha.len(),
                        rcpt.as_ptr(),
                        rcpt.len(),
                    )
                },
                CTAI_ERR_AUTHENTICATION_FAILED
            );
            // SAFETY: Valid slices.
            assert_eq!(
                unsafe {
                    ctai_wasm_verify_ste_receipt(
                        suite_id,
                        policy_preset,
                        2,
                        sender_vk.as_ptr(),
                        sender_vk.len(),
                        recip_ek.as_ptr(),
                        recip_ek.len(),
                        pt.as_ptr(),
                        pt.len(),
                        ctx_beta.as_ptr(),
                        ctx_beta.len(),
                        rcpt.as_ptr(),
                        rcpt.len(),
                    )
                },
                CTAI_ERR_AUTHENTICATION_FAILED
            );
            let mut tampered_rcpt = rcpt.clone();
            if let Some(last) = tampered_rcpt.last_mut() {
                *last ^= 0x01;
            }
            // SAFETY: Valid slices.
            assert_eq!(
                unsafe {
                    ctai_wasm_verify_ste_receipt(
                        suite_id,
                        policy_preset,
                        2,
                        sender_vk.as_ptr(),
                        sender_vk.len(),
                        recip_ek.as_ptr(),
                        recip_ek.len(),
                        pt.as_ptr(),
                        pt.len(),
                        ctx_alpha.as_ptr(),
                        ctx_alpha.len(),
                        tampered_rcpt.as_ptr(),
                        tampered_rcpt.len(),
                    )
                },
                CTAI_ERR_AUTHENTICATION_FAILED
            );

            ctai_wasm_kem_key_free(dk_h);
            ctai_wasm_sig_key_free(sig_h);
        }
    }

    #[test]
    #[allow(unsafe_code)]
    fn m2_atomic_stream_opener_expanded_commit_truncation_cap_and_free() {
        for (suite_id, policy_preset) in [(0x0102u16, 6u32), (0x0201u16, 7u32)] {
            let mut recip_seed = [0u8; SEED_BYTES];
            let mut ek_ptr = 0usize;
            let mut ek_len = 0usize;
            // SAFETY: Valid buffers and output slots.
            assert_eq!(
                unsafe {
                    ctai_wasm_kem_keygen(
                        suite_id,
                        1,
                        recip_seed.as_mut_ptr(),
                        &mut ek_ptr,
                        &mut ek_len,
                    )
                },
                CTAI_OK
            );
            // SAFETY: Buffer allocated by `ctai_wasm_kem_keygen`.
            let recip_ek = unsafe { take_buf(ek_ptr, ek_len) };

            let ctx = encode_standard_object_ctx(b"stream-tenant");

            let mut status = 0i32;
            // SAFETY: Valid slices and status pointer.
            let sealer_h = unsafe {
                ctai_wasm_stream_sealer_new(
                    suite_id,
                    policy_preset,
                    1,
                    0,
                    recip_ek.as_ptr(),
                    recip_ek.len(),
                    ctx.as_ptr(),
                    ctx.len(),
                    &mut status,
                )
            };
            assert_eq!(status, CTAI_OK);
            assert_ne!(sealer_h, 0);

            let seal_part = |part: &[u8], is_final: u8| -> Vec<u8> {
                let mut cp = 0usize;
                let mut cl = 0usize;
                // SAFETY: Valid handle, slice, and output slots.
                assert_eq!(
                    unsafe {
                        ctai_wasm_stream_sealer_seal_chunk(
                            sealer_h,
                            part.as_ptr(),
                            part.len(),
                            is_final,
                            &mut cp,
                            &mut cl,
                        )
                    },
                    CTAI_OK
                );
                // SAFETY: Buffer allocated by `ctai_wasm_stream_sealer_seal_chunk`.
                unsafe { take_buf(cp, cl) }
            };

            let c0 = seal_part(b"part-0|", 0);
            let c1 = seal_part(b"part-1|", 0);
            let c2 = seal_part(b"part-2-end", 1);
            ctai_wasm_stream_sealer_free(sealer_h);

            // 1. Happy path + freeing expanded KEM handle before chunk processing (Arc pinning)
            let mut dk_h = 0u32;
            // SAFETY: Valid seed and output slot.
            assert_eq!(
                unsafe { ctai_wasm_kem_key_expand(suite_id, recip_seed.as_ptr(), 1, &mut dk_h) },
                CTAI_OK
            );

            // Exceeding 256 MiB max_output_bytes rejected
            let mut bad_h = 0u32;
            // SAFETY: Valid handle, slice, and output slot.
            assert_eq!(
                unsafe {
                    ctai_wasm_atomic_stream_opener_new_expanded(
                        suite_id,
                        policy_preset,
                        1,
                        0,
                        dk_h,
                        ctx.as_ptr(),
                        ctx.len(),
                        MAX_ATOMIC_STREAM_MAX_BYTES + 1,
                        &mut bad_h,
                    )
                },
                CTAI_ERR_INVALID_ARGUMENT
            );

            // require_sender_signature != 0 fails closed with CTAI_ERR_POLICY_VIOLATION
            // SAFETY: Valid handle, slice, and output slot.
            assert_eq!(
                unsafe {
                    ctai_wasm_atomic_stream_opener_new_expanded(
                        suite_id,
                        policy_preset,
                        1,
                        1,
                        dk_h,
                        ctx.as_ptr(),
                        ctx.len(),
                        0,
                        &mut bad_h,
                    )
                },
                CTAI_ERR_POLICY_VIOLATION
            );
            assert_eq!(bad_h, 0);

            // Raw non-canonical AAD rejected
            let raw = b"raw-aad";
            // SAFETY: Valid handle, slice, and output slot.
            assert_eq!(
                unsafe {
                    ctai_wasm_atomic_stream_opener_new_expanded(
                        suite_id,
                        policy_preset,
                        1,
                        0,
                        dk_h,
                        raw.as_ptr(),
                        raw.len(),
                        0,
                        &mut bad_h,
                    )
                },
                CTAI_ERR_MALFORMED_HEADER
            );

            let mut atomic_h = 0u32;
            // SAFETY: Valid handle, slice, and output slot.
            assert_eq!(
                unsafe {
                    ctai_wasm_atomic_stream_opener_new_expanded(
                        suite_id,
                        policy_preset,
                        1,
                        0,
                        dk_h,
                        ctx.as_ptr(),
                        ctx.len(),
                        0,
                        &mut atomic_h,
                    )
                },
                CTAI_OK
            );
            assert_ne!(atomic_h, 0);
            // Release caller's KEM handle immediately to confirm Arc retention inside opener.
            ctai_wasm_kem_key_free(dk_h);

            let mut is_final = 99u8;
            // SAFETY: Valid handle, chunk, and output slot.
            assert_eq!(
                unsafe {
                    ctai_wasm_atomic_stream_push_chunk(
                        atomic_h,
                        c0.as_ptr(),
                        c0.len(),
                        &mut is_final,
                    )
                },
                CTAI_OK
            );
            assert_eq!(is_final, 0);

            // SAFETY: Valid handle, chunk, and output slot.
            assert_eq!(
                unsafe {
                    ctai_wasm_atomic_stream_push_chunk(
                        atomic_h,
                        c1.as_ptr(),
                        c1.len(),
                        &mut is_final,
                    )
                },
                CTAI_OK
            );
            assert_eq!(is_final, 0);

            // SAFETY: Valid handle, chunk, and output slot.
            assert_eq!(
                unsafe {
                    ctai_wasm_atomic_stream_push_chunk(
                        atomic_h,
                        c2.as_ptr(),
                        c2.len(),
                        &mut is_final,
                    )
                },
                CTAI_OK
            );
            assert_eq!(is_final, 1);

            let mut out_ptr = 0usize;
            let mut out_len = 0usize;
            // SAFETY: Valid handle and output slots.
            assert_eq!(
                unsafe {
                    ctai_wasm_atomic_stream_finish_and_commit(atomic_h, &mut out_ptr, &mut out_len)
                },
                CTAI_OK
            );
            // SAFETY: Buffer allocated by `ctai_wasm_atomic_stream_finish_and_commit`.
            let full_pt = unsafe { take_buf(out_ptr, out_len) };
            assert_eq!(full_pt.as_slice(), b"part-0|part-1|part-2-end");

            // Double commit rejected
            // SAFETY: Valid handle and output slots.
            assert_eq!(
                unsafe {
                    ctai_wasm_atomic_stream_finish_and_commit(atomic_h, &mut out_ptr, &mut out_len)
                },
                CTAI_ERR_STREAM_STATE_VIOLATION
            );
            assert_eq!(ctai_wasm_atomic_stream_opener_free(atomic_h), CTAI_OK);
            assert_eq!(ctai_wasm_atomic_stream_opener_free(atomic_h), CTAI_OK);

            // 2. Truncated stream (early finish_and_commit) rejected & aborted
            let mut dk_h2 = 0u32;
            // SAFETY: Valid seed and output slot.
            assert_eq!(
                unsafe { ctai_wasm_kem_key_expand(suite_id, recip_seed.as_ptr(), 1, &mut dk_h2) },
                CTAI_OK
            );
            let mut trunc_h = 0u32;
            // SAFETY: Valid handle, slice, and output slot.
            assert_eq!(
                unsafe {
                    ctai_wasm_atomic_stream_opener_new_expanded(
                        suite_id,
                        policy_preset,
                        1,
                        0,
                        dk_h2,
                        ctx.as_ptr(),
                        ctx.len(),
                        1024,
                        &mut trunc_h,
                    )
                },
                CTAI_OK
            );
            // SAFETY: Valid handle and chunk.
            assert_eq!(
                unsafe {
                    ctai_wasm_atomic_stream_push_chunk(
                        trunc_h,
                        c0.as_ptr(),
                        c0.len(),
                        core::ptr::null_mut(),
                    )
                },
                CTAI_OK
            );
            // SAFETY: Valid handle and output slots.
            assert_eq!(
                unsafe {
                    ctai_wasm_atomic_stream_finish_and_commit(trunc_h, &mut out_ptr, &mut out_len)
                },
                CTAI_ERR_STREAM_STATE_VIOLATION
            );
            assert_eq!(out_ptr, 0);
            assert_eq!(out_len, 0);
            assert_eq!(ctai_wasm_atomic_stream_opener_free(trunc_h), CTAI_OK);

            // 3. Max output budget exceeded rejected
            let mut cap_h = 0u32;
            // SAFETY: Valid handle, slice, and output slot.
            assert_eq!(
                unsafe {
                    ctai_wasm_atomic_stream_opener_new_expanded(
                        suite_id,
                        policy_preset,
                        1,
                        0,
                        dk_h2,
                        ctx.as_ptr(),
                        ctx.len(),
                        10,
                        &mut cap_h,
                    )
                },
                CTAI_OK
            );
            // SAFETY: Valid handle and chunk.
            assert_eq!(
                unsafe {
                    ctai_wasm_atomic_stream_push_chunk(cap_h, c0.as_ptr(), c0.len(), &mut is_final)
                },
                CTAI_OK
            );
            // SAFETY: Valid handle and chunk (exceeds 10-byte cap).
            assert_eq!(
                unsafe {
                    ctai_wasm_atomic_stream_push_chunk(cap_h, c1.as_ptr(), c1.len(), &mut is_final)
                },
                CTAI_ERR_STREAM_STATE_VIOLATION
            );
            assert_eq!(ctai_wasm_atomic_stream_opener_free(cap_h), CTAI_OK);
            ctai_wasm_kem_key_free(dk_h2);
        }
    }

    #[test]
    #[allow(unsafe_code)]
    fn m2_verify_fault_hardened_attached_detached_and_tamper() {
        for (suite_id, policy_preset) in [(0x0102u16, 6u32), (0x0201u16, 7u32)] {
            let mut sig_seed = [0u8; SEED_BYTES];
            let mut vk_ptr = 0usize;
            let mut vk_len = 0usize;
            // SAFETY: Valid buffer and output slots.
            assert_eq!(
                unsafe {
                    ctai_wasm_sig_keygen(
                        suite_id,
                        3,
                        sig_seed.as_mut_ptr(),
                        &mut vk_ptr,
                        &mut vk_len,
                    )
                },
                CTAI_OK
            );
            // SAFETY: Buffer allocated by `ctai_wasm_sig_keygen`.
            let vk = unsafe { take_buf(vk_ptr, vk_len) };

            let msg = b"fault-hardened-manifest-v1";
            let aad = b"manifest-aad";

            // Attached
            let mut env_ptr = 0usize;
            let mut env_len = 0usize;
            // SAFETY: Valid buffers and output slots.
            assert_eq!(
                unsafe {
                    ctai_wasm_sign(
                        suite_id,
                        policy_preset,
                        3,
                        sig_seed.as_ptr(),
                        3,
                        msg.as_ptr(),
                        msg.len(),
                        aad.as_ptr(),
                        aad.len(),
                        0,
                        &mut env_ptr,
                        &mut env_len,
                    )
                },
                CTAI_OK
            );
            // SAFETY: Buffer allocated by `ctai_wasm_sign`.
            let attached_env = unsafe { take_buf(env_ptr, env_len) };

            let mut out_ptr = 0usize;
            let mut out_len = 0usize;
            // SAFETY: Valid slices and output slots.
            assert_eq!(
                unsafe {
                    ctai_wasm_verify_fault_hardened(
                        suite_id,
                        policy_preset,
                        3,
                        vk.as_ptr(),
                        vk.len(),
                        attached_env.as_ptr(),
                        attached_env.len(),
                        core::ptr::null(),
                        0,
                        aad.as_ptr(),
                        aad.len(),
                        &mut out_ptr,
                        &mut out_len,
                    )
                },
                CTAI_OK
            );
            // SAFETY: Buffer allocated by `ctai_wasm_verify_fault_hardened`.
            let recovered = unsafe { take_buf(out_ptr, out_len) };
            assert_eq!(recovered.as_slice(), msg.as_slice());

            // Tampered signature byte rejected
            let mut tampered = attached_env.clone();
            if let Some(last) = tampered.last_mut() {
                *last ^= 0x80;
            }
            // SAFETY: Valid slices and output slots.
            assert_eq!(
                unsafe {
                    ctai_wasm_verify_fault_hardened(
                        suite_id,
                        policy_preset,
                        3,
                        vk.as_ptr(),
                        vk.len(),
                        tampered.as_ptr(),
                        tampered.len(),
                        core::ptr::null(),
                        0,
                        aad.as_ptr(),
                        aad.len(),
                        &mut out_ptr,
                        &mut out_len,
                    )
                },
                CTAI_ERR_AUTHENTICATION_FAILED
            );

            // Detached (including verify-only with null out slots and empty detached payload)
            // SAFETY: Valid buffers and output slots.
            assert_eq!(
                unsafe {
                    ctai_wasm_sign(
                        suite_id,
                        policy_preset,
                        3,
                        sig_seed.as_ptr(),
                        3,
                        msg.as_ptr(),
                        msg.len(),
                        aad.as_ptr(),
                        aad.len(),
                        1,
                        &mut env_ptr,
                        &mut env_len,
                    )
                },
                CTAI_OK
            );
            // SAFETY: Buffer allocated by `ctai_wasm_sign`.
            let detached_env = unsafe { take_buf(env_ptr, env_len) };

            // SAFETY: Valid slices and null output slots (verify-only).
            assert_eq!(
                unsafe {
                    ctai_wasm_verify_fault_hardened(
                        suite_id,
                        policy_preset,
                        3,
                        vk.as_ptr(),
                        vk.len(),
                        detached_env.as_ptr(),
                        detached_env.len(),
                        msg.as_ptr(),
                        msg.len(),
                        aad.as_ptr(),
                        aad.len(),
                        core::ptr::null_mut(),
                        core::ptr::null_mut(),
                    )
                },
                CTAI_OK
            );

            // Detached tampered payload rejected
            let bad_msg = b"fault-hardened-manifest-v2";
            // SAFETY: Valid slices.
            assert_eq!(
                unsafe {
                    ctai_wasm_verify_fault_hardened(
                        suite_id,
                        policy_preset,
                        3,
                        vk.as_ptr(),
                        vk.len(),
                        detached_env.as_ptr(),
                        detached_env.len(),
                        bad_msg.as_ptr(),
                        bad_msg.len(),
                        aad.as_ptr(),
                        aad.len(),
                        &mut out_ptr,
                        &mut out_len,
                    )
                },
                CTAI_ERR_AUTHENTICATION_FAILED
            );

            // Detached empty 0-byte payload with non-null dangling/valid ptr
            let empty_sentinel = [0u8; 1];
            // SAFETY: Valid buffers and output slots.
            assert_eq!(
                unsafe {
                    ctai_wasm_sign(
                        suite_id,
                        policy_preset,
                        3,
                        sig_seed.as_ptr(),
                        3,
                        empty_sentinel.as_ptr(),
                        0,
                        aad.as_ptr(),
                        aad.len(),
                        1,
                        &mut env_ptr,
                        &mut env_len,
                    )
                },
                CTAI_OK
            );
            // SAFETY: Buffer allocated by `ctai_wasm_sign`.
            let empty_det_env = unsafe { take_buf(env_ptr, env_len) };
            // SAFETY: Non-null detached ptr with len 0 selects detached empty payload.
            assert_eq!(
                unsafe {
                    ctai_wasm_verify_fault_hardened(
                        suite_id,
                        policy_preset,
                        3,
                        vk.as_ptr(),
                        vk.len(),
                        empty_det_env.as_ptr(),
                        empty_det_env.len(),
                        empty_sentinel.as_ptr(),
                        0,
                        aad.as_ptr(),
                        aad.len(),
                        &mut out_ptr,
                        &mut out_len,
                    )
                },
                CTAI_OK
            );
        }
    }

    #[test]
    #[allow(unsafe_code)]
    fn m2_seal_authenticated_object_uses_v1_drbg_never_fast_drbg() {
        let suite_id = 0x0201u16;
        let mut kem_seed = [0u8; SEED_BYTES];
        let mut ek_ptr = 0usize;
        let mut ek_len = 0usize;
        // SAFETY: Valid buffers and output slots.
        assert_eq!(
            unsafe {
                ctai_wasm_kem_keygen(suite_id, 1, kem_seed.as_mut_ptr(), &mut ek_ptr, &mut ek_len)
            },
            CTAI_OK
        );
        // SAFETY: Buffer allocated by `ctai_wasm_kem_keygen`.
        let ek = unsafe { take_buf(ek_ptr, ek_len) };

        let mut sig_seed = [0u8; SEED_BYTES];
        let mut vk_ptr = 0usize;
        let mut vk_len = 0usize;
        // SAFETY: Valid buffers and output slots.
        assert_eq!(
            unsafe {
                ctai_wasm_sig_keygen(suite_id, 1, sig_seed.as_mut_ptr(), &mut vk_ptr, &mut vk_len)
            },
            CTAI_OK
        );
        // SAFETY: Buffer allocated by `ctai_wasm_sig_keygen`.
        let _vk = unsafe { take_buf(vk_ptr, vk_len) };

        let mut sk_h = 0u32;
        // SAFETY: Valid seed and output slot.
        assert_eq!(
            unsafe { ctai_wasm_sig_key_prepare(suite_id, sig_seed.as_ptr(), 1, &mut sk_h) },
            CTAI_OK
        );
        let ctx = encode_standard_object_ctx(b"drbg-isolation-tenant");

        let v1_thread = std::thread::spawn(move || {
            assert!(WASM_V1_DRBG.with(|c| c.borrow().is_none()));
            assert!(WASM_FAST_DRBG.with(|c| c.borrow().is_none()));

            let pt = b"v1-drbg-check";
            let mut env_ptr = 0usize;
            let mut env_len = 0usize;
            // SAFETY: Valid slices, handle, and output slots.
            assert_eq!(
                unsafe {
                    ctai_wasm_seal_authenticated_object_prepared(
                        suite_id,
                        7,
                        1,
                        ek.as_ptr(),
                        ek.len(),
                        sk_h,
                        pt.as_ptr(),
                        pt.len(),
                        ctx.as_ptr(),
                        ctx.len(),
                        &mut env_ptr,
                        &mut env_len,
                    )
                },
                CTAI_OK
            );
            // SAFETY: Buffer allocated by `ctai_wasm_seal_authenticated_object_prepared`.
            let _ = unsafe { take_buf(env_ptr, env_len) };

            assert!(WASM_V1_DRBG.with(|c| c.borrow().is_some()));
            assert!(WASM_FAST_DRBG.with(|c| c.borrow().is_none()));
        });
        assert!(v1_thread.join().is_ok());

        ctai_wasm_sig_key_free(sk_h);
    }

    #[test]
    #[allow(unsafe_code)]
    fn overlapping_output_slots_rejected_without_clobbering() {
        let slot_sz = core::mem::size_of::<usize>();

        // 1. Partially overlapping (1-byte offset) out_ptr_slot / out_len_slot in ctai_wasm_seal
        let mut raw = [0xA5u8; 32];
        let base = raw.as_mut_ptr();
        // SAFETY: Both pointers stay well within the 32-byte `raw` buffer; overlap must be caught before any write.
        let rc = unsafe {
            ctai_wasm_seal(
                0x0201,
                7,
                1,
                0,
                b"ek".as_ptr(),
                2,
                core::ptr::null(),
                1,
                b"pt".as_ptr(),
                2,
                core::ptr::null(),
                0,
                base.cast::<usize>(),
                base.add(1).cast::<usize>(),
            )
        };
        assert_eq!(rc, CTAI_ERR_INVALID_ARGUMENT);
        assert_eq!(raw, [0xA5u8; 32]);

        // 2. Partially overlapping out slots in ctai_wasm_open_authenticated_object_expanded_with_receipt
        let mut four = [0x5Au8; 64];
        let fbase = four.as_mut_ptr();
        // SAFETY: All 4 pointers lie inside `four`; slots 2 and 3 overlap by `slot_sz - 1` bytes.
        let rc = unsafe {
            ctai_wasm_open_authenticated_object_expanded_with_receipt(
                0x0201,
                7,
                1,
                0,
                b"vk".as_ptr(),
                2,
                b"env".as_ptr(),
                3,
                b"aad".as_ptr(),
                3,
                fbase.cast::<usize>(),
                fbase.add(slot_sz).cast::<usize>(),
                fbase.add(2 * slot_sz).cast::<usize>(),
                fbase.add(2 * slot_sz + 1).cast::<usize>(),
            )
        };
        assert_eq!(rc, CTAI_ERR_INVALID_ARGUMENT);
        assert_eq!(four, [0x5Au8; 64]);

        // 3. Identically aliased out slots in ctai_wasm_context_encode_canonical
        let mut ctx_raw = [0x3Cu8; 32];
        let cbase = ctx_raw.as_mut_ptr();
        let blob = pack_ctx_entries(&[(b"k", b"v")]);
        // SAFETY: Both pointers alias the start of `ctx_raw`; overlap must fail before clearing.
        let rc = unsafe {
            ctai_wasm_context_encode_canonical(
                CTAI_CTX_SCHEMA_CUSTOM,
                1,
                blob.as_ptr(),
                blob.len(),
                cbase.cast::<usize>(),
                cbase.cast::<usize>(),
            )
        };
        assert_eq!(rc, CTAI_ERR_INVALID_ARGUMENT);
        assert_eq!(ctx_raw, [0x3Cu8; 32]);

        // 4. Overlapping seed & ek output slot in ctai_wasm_kem_keygen
        let mut kg_raw = [0x7Eu8; 96];
        let kbase = kg_raw.as_mut_ptr();
        // SAFETY: `out_ek_ptr_slot` starts at byte 60, overlapping the 64-byte seed buffer.
        let rc = unsafe {
            ctai_wasm_kem_keygen(
                0x0201,
                1,
                kbase,
                kbase.add(60).cast::<usize>(),
                kbase.add(64 + slot_sz).cast::<usize>(),
            )
        };
        assert_eq!(rc, CTAI_ERR_INVALID_ARGUMENT);
        assert_eq!(kg_raw, [0x7Eu8; 96]);

        // 5. Overlapping output slots in ctai_wasm_verify & ctai_wasm_verify_fault_hardened
        let mut ver_raw = [0x91u8; 32];
        let vbase = ver_raw.as_mut_ptr();
        // SAFETY: Both pointers lie inside `ver_raw` and overlap by `slot_sz - 2` bytes.
        let rc = unsafe {
            ctai_wasm_verify(
                0x0201,
                7,
                1,
                b"vk".as_ptr(),
                2,
                b"env".as_ptr(),
                3,
                core::ptr::null(),
                0,
                0,
                core::ptr::null(),
                0,
                vbase.cast::<usize>(),
                vbase.add(2).cast::<usize>(),
            )
        };
        assert_eq!(rc, CTAI_ERR_INVALID_ARGUMENT);
        assert_eq!(ver_raw, [0x91u8; 32]);

        // SAFETY: Both pointers lie inside `ver_raw` and overlap by `slot_sz - 1` bytes.
        let rc = unsafe {
            ctai_wasm_verify_fault_hardened(
                0x0201,
                7,
                1,
                b"vk".as_ptr(),
                2,
                b"env".as_ptr(),
                3,
                core::ptr::null(),
                0,
                core::ptr::null(),
                0,
                vbase.cast::<usize>(),
                vbase.add(1).cast::<usize>(),
            )
        };
        assert_eq!(rc, CTAI_ERR_INVALID_ARGUMENT);
        assert_eq!(ver_raw, [0x91u8; 32]);

        // 6. Overlapping outputs in ctai_wasm_inspect_header, ctai_wasm_session_initiate, ctai_wasm_session_info
        let mut hdr_raw = [0x44u8; 16];
        let hbase = hdr_raw.as_mut_ptr();
        // SAFETY: `out_type_u8` at byte 1 overlaps `out_suite_u16` at bytes 0..2.
        let rc = unsafe {
            ctai_wasm_inspect_header(
                b"env".as_ptr(),
                3,
                hbase.cast::<u16>(),
                hbase.add(1),
                hbase.add(4).cast::<u16>(),
                hbase.add(8).cast::<u32>(),
            )
        };
        assert_eq!(rc, CTAI_ERR_INVALID_ARGUMENT);
        assert_eq!(hdr_raw, [0x44u8; 16]);

        let mut sess_raw = [0x66u8; 32];
        let sbase = sess_raw.as_mut_ptr();
        // SAFETY: `out_hello_ptr_ptr` at byte 2 overlaps `out_pending_handle_ptr` (u32 at 0..4).
        let rc = unsafe {
            ctai_wasm_session_initiate(
                0x0201,
                2,
                1,
                0,
                b"ek".as_ptr(),
                2,
                core::ptr::null(),
                0,
                sbase.cast::<u32>(),
                sbase.add(2).cast::<usize>(),
                sbase.add(16).cast::<usize>(),
            )
        };
        assert_eq!(rc, CTAI_ERR_INVALID_ARGUMENT);
        assert_eq!(sess_raw, [0x66u8; 32]);

        let mut info_raw = [0x88u8; 32];
        let ibase = info_raw.as_mut_ptr();
        // SAFETY: `out_rx_gen_ptr` at byte 12 overlaps `out_tx_gen_ptr` (u64 at 8..16).
        let rc = unsafe {
            ctai_wasm_session_info(
                0,
                ibase.cast::<u32>(),
                ibase.add(4).cast::<u32>(),
                ibase.add(8).cast::<u64>(),
                ibase.add(12).cast::<u64>(),
            )
        };
        assert_eq!(rc, CTAI_ERR_INVALID_ARGUMENT);
        assert_eq!(info_raw, [0x88u8; 32]);
    }
}
