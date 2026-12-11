//! Hardware & OS side-channel/memory guards (`SPEC.md` §3, `ADR-004`).
//!
//! This is the **sole module** in `ctai-primitives` permitted to invoke narrow OS FFI
//! (`VirtualAlloc`/`VirtualProtect`/`VirtualQuery`/`VirtualLock`/`VirtualUnlock`/`VirtualFree`
//! on Windows; `mmap`/`mprotect`/`madvise`/`minherit`/`mlock`/`munlock`/`munmap`/`prctl`/
//! `setrlimit`/`pthread_atfork` on Unix) and runtime-guarded ARMv8.4 `FEAT_DIT` (`PSTATE.DIT`)
//! instructions. Every `unsafe` block carries an explicit `// SAFETY:` justification.

use zeroize::Zeroize;

use crate::error::CtaiError;

/// Policy governing OS memory-locking (`mlock` / `VirtualLock`) for secret buffers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MemoryLockPolicy {
    /// Attempt OS memory lock; continue safely (still zeroizing on drop) if OS quota denies it.
    BestEffort,
    /// Fail closed with [`CtaiError::PolicyViolation`] if OS memory locking is unavailable.
    Strict,
}

/// Legacy RAII guard that locks a borrowed byte slice against OS swap-to-disk and zeroizes it on drop.
///
/// # Warning: POSIX Page-Granularity Non-Refcounting
/// POSIX `mlock(2)` and `munlock(2)` operate on whole OS virtual memory pages and are **not**
/// reference-counted. When two borrowed buffers (stack variables or heap allocations) share an OS
/// page, dropping the first `MemoryLockGuard` invokes `munlock` on that entire page, silently
/// unlocking sibling secrets still in use. Furthermore, borrowed stack/heap slices cannot safely
/// receive `PROT_NONE` guard pages or `MADV_WIPEONFORK` / `MADV_DONTDUMP`.
///
/// Prefer `GuardedSecretBox<T>` (available under `feature = "std"`) for dedicated page-aligned,
/// sibling-isolated secret storage with leading/trailing guard pages, canaries, dump/fork
/// protection, and independent per-allocation lock lifecycles.
pub struct MemoryLockGuard<'a> {
    buf: &'a mut [u8],
    locked: bool,
}

impl<'a> MemoryLockGuard<'a> {
    /// Locks `buf` according to `policy`. On `Drop`, the buffer is zeroized and unlocked.
    pub fn new(buf: &'a mut [u8], policy: MemoryLockPolicy) -> Result<Self, CtaiError> {
        let locked = if buf.is_empty() {
            false
        } else {
            os_lock_memory(buf.as_ptr(), buf.len())
        };

        if !locked && !buf.is_empty() && policy == MemoryLockPolicy::Strict {
            buf.zeroize();
            return Err(CtaiError::PolicyViolation);
        }

        Ok(Self { buf, locked })
    }

    /// Returns whether the OS memory lock actually succeeded.
    #[inline]
    pub const fn is_locked(&self) -> bool {
        self.locked
    }

    /// Returns a shared reference to the protected secret buffer.
    #[inline]
    pub fn as_slice(&self) -> &[u8] {
        self.buf
    }

    /// Returns a mutable reference to the protected secret buffer.
    #[inline]
    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        self.buf
    }
}

impl Drop for MemoryLockGuard<'_> {
    fn drop(&mut self) {
        self.buf.zeroize();
        if self.locked && !self.buf.is_empty() {
            os_unlock_memory(self.buf.as_ptr(), self.buf.len());
        }
    }
}

#[cfg(feature = "std")]
const GUARDED_CANARY_BYTES: usize = 16;

#[cfg(feature = "std")]
static GUARDED_CANARY_VIOLATIONS: core::sync::atomic::AtomicU64 =
    core::sync::atomic::AtomicU64::new(0);

/// Returns the cumulative number of [`GuardedSecretBox`] drops that observed a corrupted
/// pre-payload canary outside of a POSIX fork-wipe transition.
#[cfg(feature = "std")]
#[inline]
pub fn guarded_canary_violation_count() -> u64 {
    GUARDED_CANARY_VIOLATIONS.load(core::sync::atomic::Ordering::Acquire)
}

/// Marker trait for secret payload types that can be safely stored inside a fork-wiped
/// [`GuardedSecretBox`].
///
/// # Safety
/// Implementors MUST guarantee BOTH of the following invariants:
/// 1. The all-zero bit pattern is a valid, inhabited value of `Self` (so OS fork-wipe pages
///    such as Linux `MADV_WIPEONFORK` or BSD `INHERIT_ZERO` can never cause undefined behavior
///    when inspecting the mapping after `fork(2)`).
/// 2. `!core::mem::needs_drop::<Self>()` holds (enforced statically by the `Copy` supertrait)
///    so dropping a fork-wiped mapping never executes drop glue on zeroed pointers or handles.
#[allow(unsafe_code)]
pub unsafe trait ZeroValidSecret: Zeroize + Copy {}

macro_rules! impl_zero_valid_secret_primitives {
    ($($ty:ty),+ $(,)?) => {
        $(
            #[allow(unsafe_code)]
            // SAFETY: Primitive integer types are `Copy` (`!needs_drop`) and every all-zero bit
            // pattern is a valid representation of `0`.
            unsafe impl ZeroValidSecret for $ty {}
        )+
    };
}

impl_zero_valid_secret_primitives!(
    u8, u16, u32, u64, u128, usize, i8, i16, i32, i64, i128, isize
);

#[allow(unsafe_code)]
// SAFETY: Fixed-size arrays of `ZeroValidSecret` elements are `Copy` (`!needs_drop`) and
// element-wise all-zero bit patterns remain valid.
unsafe impl<T: ZeroValidSecret, const N: usize> ZeroValidSecret for [T; N] {}

#[cfg(feature = "std")]
struct GuardedRegion {
    base: *mut u8,
    total_len: usize,
    data_offset: usize,
    data_len: usize,
    is_locked: bool,
}

#[cfg(feature = "std")]
impl Drop for GuardedRegion {
    fn drop(&mut self) {
        #[allow(unsafe_code)]
        // SAFETY: `self.base + self.data_offset` points to the live RW data page range of length
        // `self.data_len` allocated by `os_alloc_guarded_region` and mapped until `os_free_guarded_region`.
        let data_ptr = unsafe { self.base.add(self.data_offset) };
        volatile_zeroize_region(data_ptr, self.data_len);
        if self.is_locked {
            os_unlock_memory(data_ptr, self.data_len);
        }
        os_free_guarded_region(self.base, self.total_len);
    }
}

/// Page-aligned, sibling-isolated secret container backed by dedicated OS virtual memory
/// (`feature = "std"`).
///
/// Memory layout:
/// `[1 leading PROT_NONE / PAGE_NOACCESS guard page]`
/// `[N secret data pages (RW), right-aligned payload preceded by a 16-byte random canary]`
/// `[1 trailing PROT_NONE / PAGE_NOACCESS guard page]`
///
/// Because every `GuardedSecretBox<T>` owns its own OS pages, dropping one instance can never
/// `munlock` a sibling secret (solving POSIX non-refcounted `mlock` page collisions). On Unix,
/// data pages additionally request dump/fork exclusion (`MADV_DONTDUMP`, `MADV_WIPEONFORK` on
/// Linux/Android; `MADV_NOCORE` / `minherit(INHERIT_ZERO | MAP_INHERIT_ZERO)` on BSD;
/// `MADV_ZERO_WIRED_PAGES` on Apple). If OS `mlock` / `VirtualLock` is denied by process quota,
/// allocation still succeeds cleanly with `is_memory_locked() == false` while preserving guard
/// pages, dump/fork advice, canary checks, and full volatile page wipe on drop.
///
/// Deliberately omits `Clone`, `Debug`, `Deref`, and `DerefMut` to prevent accidental secret
/// duplication, logging, or unchecked dereferencing that would bypass fork-epoch and canary checks;
/// callers access the secret exclusively through [`Self::try_as_ref`] and [`Self::try_as_mut`].
#[cfg(feature = "std")]
pub struct GuardedSecretBox<T: ZeroValidSecret> {
    region: GuardedRegion,
    payload_ptr: core::ptr::NonNull<T>,
    canary_ptr: core::ptr::NonNull<[u8; GUARDED_CANARY_BYTES]>,
    canary: [u8; GUARDED_CANARY_BYTES],
    fork_epoch: (u32, u64),
    _marker: core::marker::PhantomData<T>,
}

#[cfg(feature = "std")]
#[allow(unsafe_code)]
// SAFETY: `GuardedSecretBox<T>` uniquely owns the `T` inside its dedicated private OS mapping.
unsafe impl<T: ZeroValidSecret + Send> Send for GuardedSecretBox<T> {}

#[cfg(feature = "std")]
#[allow(unsafe_code)]
// SAFETY: Shared references `&GuardedSecretBox<T>` expose only `&T` through `try_as_ref`.
unsafe impl<T: ZeroValidSecret + Sync> Sync for GuardedSecretBox<T> {}

#[cfg(feature = "std")]
impl<T: ZeroValidSecret> zeroize::ZeroizeOnDrop for GuardedSecretBox<T> {}

#[cfg(feature = "std")]
impl<T: ZeroValidSecret> GuardedSecretBox<T> {
    fn try_new_zeroed() -> Result<Self, CtaiError> {
        const {
            assert!(!core::mem::needs_drop::<T>());
        }
        if core::mem::needs_drop::<T>() {
            return Err(CtaiError::InvalidKeyLength);
        }

        let page_size = os_page_size();
        let align = core::mem::align_of::<T>();
        if !page_size.is_power_of_two()
            || page_size < 4096
            || !align.is_power_of_two()
            || align > page_size
        {
            return Err(CtaiError::InvalidKeyLength);
        }

        let size = core::mem::size_of::<T>();
        let slot_size = if size == 0 { align } else { size };
        let required = GUARDED_CANARY_BYTES
            .checked_add(slot_size)
            .ok_or(CtaiError::InvalidKeyLength)?;
        let page_mask = page_size - 1;
        let data_len = required
            .checked_add(page_mask)
            .map(|v| v & !page_mask)
            .ok_or(CtaiError::InvalidKeyLength)?;
        let total_len = data_len
            .checked_add(page_size)
            .and_then(|v| v.checked_add(page_size))
            .ok_or(CtaiError::InvalidKeyLength)?;

        // Right-align payload flush against the trailing guard page with zero hardware divisions.
        // Because `size_of::<T>()` (and `slot_size`) and `data_len` are both multiples of `align`,
        // `payload_offset` is strictly aligned to `align` and `>= GUARDED_CANARY_BYTES`.
        let payload_offset = (data_len - slot_size) & !(align - 1);
        let canary_offset = payload_offset - GUARDED_CANARY_BYTES;

        let mut canary = [0u8; GUARDED_CANARY_BYTES];
        if getrandom::fill(&mut canary).is_err() {
            return Err(CtaiError::EntropyFailure);
        }

        let fork_epoch = current_fork_epoch();
        let region = match os_alloc_guarded_region(page_size, data_len, total_len) {
            Ok(r) => r,
            Err(err) => {
                canary.zeroize();
                return Err(err);
            }
        };

        #[allow(unsafe_code)]
        // SAFETY: `region.base + region.data_offset` is a page-aligned RW region of `data_len`
        // bytes (`canary_offset + 16 == payload_offset`, `payload_offset + size <= data_len`).
        // Alignment is guaranteed because `page_size >= align` and both are powers of two.
        // `T: ZeroValidSecret` guarantees the all-zero bit pattern is a valid inhabited `T`.
        let (canary_ptr, payload_ptr) = unsafe {
            let data_base = region.base.add(region.data_offset);
            let raw_canary = data_base
                .add(canary_offset)
                .cast::<[u8; GUARDED_CANARY_BYTES]>();
            let raw_payload = data_base.add(payload_offset).cast::<T>();
            core::ptr::write(raw_canary, canary);
            core::ptr::write_bytes(raw_payload, 0, 1);
            (
                core::ptr::NonNull::new_unchecked(raw_canary),
                core::ptr::NonNull::new_unchecked(raw_payload),
            )
        };

        Ok(Self {
            region,
            payload_ptr,
            canary_ptr,
            canary,
            fork_epoch,
            _marker: core::marker::PhantomData,
        })
    }

    /// Allocates a dedicated guarded, page-aligned OS memory region holding `val`, zeroizing the
    /// local parameter copy `val` on both success and failure.
    ///
    /// Prefer [`Self::try_new_with`] (zero intermediate stack copies) or [`Self::try_from_mut`]
    /// (zeroizes caller's source buffer unconditionally) whenever constructing from sensitive
    /// key material.
    ///
    /// Fails closed (and zeroizes `val`) if `align_of::<T>()` exceeds the OS page size,
    /// allocation sizing overflows, OS entropy fails, or OS mapping/guard-page setup fails.
    /// If only `mlock`/`VirtualLock` fails due to low quota, allocation succeeds cleanly with
    /// [`Self::is_memory_locked`] returning `false`.
    pub fn try_new(mut val: T) -> Result<Self, CtaiError> {
        let boxed = match Self::try_new_zeroed() {
            Ok(b) => b,
            Err(err) => {
                val.zeroize();
                return Err(err);
            }
        };

        #[allow(unsafe_code)]
        // SAFETY: `boxed.payload_ptr` points to uniquely owned, properly aligned RW memory inside
        // `boxed.region`, and `T: ZeroValidSecret` is `Copy` (`!needs_drop`).
        unsafe {
            core::ptr::write(boxed.payload_ptr.as_ptr(), val);
        }
        val.zeroize();
        Ok(boxed)
    }

    /// Allocates a zero-initialized guarded page and initializes the secret in-place via `init`
    /// with zero intermediate stack copies.
    ///
    /// Because `T: ZeroValidSecret`, the backing slot is valid when all-zero prior to calling
    /// `init`. If `init` returns `Err(e)`, the guarded mapping is immediately dropped,
    /// volatile-wiped, unlocked, and unmapped before returning `Err(e)`.
    pub fn try_new_with<F>(init: F) -> Result<Self, CtaiError>
    where
        F: FnOnce(&mut T) -> Result<(), CtaiError>,
    {
        let mut boxed = Self::try_new_zeroed()?;
        #[allow(unsafe_code)]
        // SAFETY: `boxed.payload_ptr` points to a uniquely owned, aligned, zero-initialized
        // `T: ZeroValidSecret` inside `boxed.region`.
        let init_res = init(unsafe { boxed.payload_ptr.as_mut() });
        match init_res {
            Ok(()) => Ok(boxed),
            Err(err) => {
                drop(boxed);
                Err(err)
            }
        }
    }

    /// Allocates a guarded page, copies `*src` directly into guarded memory without an
    /// intermediate by-value stack parameter, and unconditionally calls `src.zeroize()` before
    /// returning on both success and error.
    pub fn try_from_mut(src: &mut T) -> Result<Self, CtaiError> {
        let res = Self::try_new_with(|dst| {
            #[allow(unsafe_code)]
            // SAFETY: `src` is a valid caller-owned `&mut T` and `dst` lies inside a freshly
            // allocated dedicated OS mapping, so they cannot overlap. Both are properly aligned
            // and valid for `size_of::<T>()` bytes, and `T: ZeroValidSecret` is `Copy`.
            unsafe {
                core::ptr::copy_nonoverlapping(core::ptr::from_ref(src), dst, 1);
            }
            Ok(())
        });
        src.zeroize();
        res
    }

    /// Returns `true` if the backing secret data pages are locked in RAM (`mlock` / `VirtualLock`).
    #[inline]
    pub const fn is_memory_locked(&self) -> bool {
        self.region.is_locked
    }

    /// Returns `true` if the current process fork epoch differs from the epoch at allocation,
    /// indicating the backing pages may have been wiped by OS fork-isolation (`MADV_WIPEONFORK`
    /// / `INHERIT_ZERO`).
    #[inline]
    pub fn is_fork_wiped(&self) -> bool {
        current_fork_epoch() != self.fork_epoch
    }

    /// Verifies in constant time that the 16-byte pre-payload canary has not been overwritten.
    #[inline]
    pub fn canary_intact(&self) -> bool {
        #[allow(unsafe_code)]
        // SAFETY: `canary_ptr` points to a valid initialized 16-byte canary inside `self.region`,
        // which remains readable and mapped for the entire lifetime of `self`.
        let observed = unsafe { self.canary_ptr.as_ref() };
        crate::ct_eq(observed, &self.canary)
    }

    /// Returns a shared reference to the secret only if neither a fork wipe nor canary tampering
    /// has occurred; fails closed with [`CtaiError::FaultDetected`] otherwise.
    #[inline]
    pub fn try_as_ref(&self) -> Result<&T, CtaiError> {
        if self.is_fork_wiped() || !self.canary_intact() {
            return Err(CtaiError::FaultDetected);
        }
        #[allow(unsafe_code)]
        // SAFETY: `payload_ptr` points to an initialized, aligned `T: ZeroValidSecret` owned by `self`.
        Ok(unsafe { self.payload_ptr.as_ref() })
    }

    /// Returns a mutable reference to the secret only if neither a fork wipe nor canary tampering
    /// has occurred; fails closed with [`CtaiError::FaultDetected`] otherwise.
    #[inline]
    pub fn try_as_mut(&mut self) -> Result<&mut T, CtaiError> {
        if self.is_fork_wiped() || !self.canary_intact() {
            return Err(CtaiError::FaultDetected);
        }
        #[allow(unsafe_code)]
        // SAFETY: `&mut self` grants exclusive access to the initialized `T: ZeroValidSecret`.
        Ok(unsafe { self.payload_ptr.as_mut() })
    }

    /// Verifies canary and fork-epoch integrity before dropping and scrubbing the secret mapping.
    ///
    /// Always drops and volatile-wipes `self`, returning `Err(CtaiError::FaultDetected)` if
    /// canary tampering or a fork-wipe transition was detected.
    pub fn into_verified_drop(self) -> Result<(), CtaiError> {
        let intact = !self.is_fork_wiped() && self.canary_intact();
        drop(self);
        if intact {
            Ok(())
        } else {
            Err(CtaiError::FaultDetected)
        }
    }
}

#[cfg(feature = "std")]
impl<T: ZeroValidSecret> Drop for GuardedSecretBox<T> {
    fn drop(&mut self) {
        let canary_ok = self.canary_intact();
        if !canary_ok && !self.is_fork_wiped() {
            GUARDED_CANARY_VIOLATIONS.fetch_add(1, core::sync::atomic::Ordering::AcqRel);
        }
        #[allow(unsafe_code)]
        // SAFETY: `payload_ptr` holds the uniquely owned initialized `T: ZeroValidSecret`
        // (`Copy` with `!needs_drop`). Zeroizing scrubs the payload immediately before
        // `self.region` drops to volatile-wipe the full data page range, unlock, and unmap/free.
        unsafe {
            (*self.payload_ptr.as_ptr()).zeroize();
        }
        self.canary.zeroize();
    }
}

/// Best-effort process-level core-dump suppression (`PR_SET_DUMPABLE = 0` on Linux/Android and
/// `RLIMIT_CORE = 0` on Unix).
///
/// Returns `true` when the OS confirmed core-dump suppression; returns `false` on Windows
/// (where dump exclusion is handled via `VirtualLock` and OS policy) or if denied by the OS.
#[cfg(feature = "std")]
pub fn set_process_undumpable() -> bool {
    #[cfg(unix)]
    {
        let rlim = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        #[allow(unsafe_code)]
        // SAFETY: `rlim` is a valid initialized `libc::rlimit` passed to `setrlimit(RLIMIT_CORE)`.
        let rlimit_ok = unsafe { libc::setrlimit(libc::RLIMIT_CORE, &rlim) } == 0;

        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            #[allow(unsafe_code)]
            // SAFETY: `prctl(PR_SET_DUMPABLE, 0, 0, 0, 0)` takes scalar flags and disables core
            // dumps / ptrace attachment for the current process.
            let prctl_ok = unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) } == 0;
            prctl_ok && rlimit_ok
        }
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        {
            rlimit_ok
        }
    }
    #[cfg(not(unix))]
    {
        false
    }
}

/// RAII guard for ARMv8.4 Data Independent Timing (`PSTATE.DIT`), mitigating DMP/GoFetch.
///
/// Guarded strictly by runtime `FEAT_DIT` detection under `std` (or compile-time
/// `target_feature = "dit"` under `#![no_std]`) so older ARMv8.0–v8.3 CPUs never trap
/// with `SIGILL` (`ADR-004`). Strictly `!Send` and `!Sync` so `PSTATE.DIT` is always restored
/// on the same OS thread that enabled it. Zero-cost no-op on non-`aarch64` targets.
pub struct DitGuard {
    #[cfg(target_arch = "aarch64")]
    previous_dit: Option<u64>,
    _not_send_sync: core::marker::PhantomData<*mut ()>,
}

impl DitGuard {
    /// Enables `PSTATE.DIT` when supported by the running CPU, returning an RAII restore guard.
    #[inline]
    pub fn enter() -> Self {
        #[cfg(target_arch = "aarch64")]
        {
            if cpu_supports_dit() {
                let prev = aarch64_enable_dit();
                return Self {
                    previous_dit: Some(prev),
                    _not_send_sync: core::marker::PhantomData,
                };
            }
            Self {
                previous_dit: None,
                _not_send_sync: core::marker::PhantomData,
            }
        }
        #[cfg(not(target_arch = "aarch64"))]
        {
            Self {
                _not_send_sync: core::marker::PhantomData,
            }
        }
    }
}

impl Drop for DitGuard {
    #[inline]
    fn drop(&mut self) {
        #[cfg(target_arch = "aarch64")]
        {
            if let Some(prev) = self.previous_dit {
                aarch64_restore_dit(prev);
            }
        }
    }
}

/// Returns `(pid, fork_generation)` to detect POSIX `fork()` inheritance in `CTAI-DRBG-v1`.
///
/// Under `#![no_std]` without an OS process model, returns `(0, 0)`.
#[inline]
pub fn current_fork_epoch() -> (u32, u64) {
    #[cfg(feature = "std")]
    {
        (std::process::id(), unix_fork_generation())
    }
    #[cfg(not(feature = "std"))]
    {
        (0, 0)
    }
}

#[cfg(all(feature = "std", windows))]
#[allow(unsafe_code)]
fn os_lock_memory(ptr: *const u8, len: usize) -> bool {
    // SAFETY: `ptr` points to a valid live byte slice of length `len` owned by `MemoryLockGuard`.
    let rc = unsafe { windows_sys::Win32::System::Memory::VirtualLock(ptr.cast(), len) };
    rc != 0
}

#[cfg(all(feature = "std", windows))]
#[allow(unsafe_code)]
fn os_unlock_memory(ptr: *const u8, len: usize) {
    // SAFETY: `ptr`/`len` match the exact region previously locked by `VirtualLock`.
    let _ = unsafe { windows_sys::Win32::System::Memory::VirtualUnlock(ptr.cast(), len) };
}

#[cfg(all(feature = "std", unix))]
#[allow(unsafe_code)]
fn os_lock_memory(ptr: *const u8, len: usize) -> bool {
    // SAFETY: `ptr` points to a valid live byte slice of length `len` owned by `MemoryLockGuard`.
    // Note: `MADV_WIPEONFORK` requires dedicated page-aligned isolated `mmap` allocations and must
    // NOT be called on arbitrary stack or heap slices, where it either fails with `EINVAL` or
    // wipes adjacent allocator metadata / stack frames in forked children. Fork isolation for
    // RNG state is enforced via `pthread_atfork` in `current_fork_epoch()`.
    let rc = unsafe { libc::mlock(ptr.cast(), len) };
    rc == 0
}

#[cfg(all(feature = "std", unix))]
#[allow(unsafe_code)]
fn os_unlock_memory(ptr: *const u8, len: usize) {
    // SAFETY: `ptr`/`len` match the exact region previously locked by `mlock`.
    let _ = unsafe { libc::munlock(ptr.cast(), len) };
}

#[cfg(not(all(feature = "std", any(windows, unix))))]
fn os_lock_memory(_ptr: *const u8, _len: usize) -> bool {
    false
}

#[cfg(not(all(feature = "std", any(windows, unix))))]
fn os_unlock_memory(_ptr: *const u8, _len: usize) {}

#[cfg(feature = "std")]
#[allow(unsafe_code)]
fn volatile_zeroize_region(ptr: *mut u8, len: usize) {
    // SAFETY: Caller guarantees `ptr..ptr + len` is a valid writable byte range.
    for offset in 0..len {
        unsafe {
            core::ptr::write_volatile(ptr.add(offset), 0u8);
        }
    }
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
}

#[cfg(all(feature = "std", windows))]
#[allow(unsafe_code)]
fn os_page_size() -> usize {
    use std::sync::OnceLock;
    use windows_sys::Win32::System::Memory::{
        MEM_COMMIT, MEM_RELEASE, MEM_RESERVE, MEMORY_BASIC_INFORMATION, PAGE_READWRITE,
        VirtualAlloc, VirtualFree, VirtualQuery,
    };

    static PAGE_SIZE: OnceLock<usize> = OnceLock::new();
    *PAGE_SIZE.get_or_init(|| {
        // SAFETY: Committing 1 byte commits one OS virtual page; `VirtualQuery` reports its
        // exact page size in `RegionSize`, and `VirtualFree` immediately releases the probe.
        let probe = unsafe {
            VirtualAlloc(
                core::ptr::null(),
                1,
                MEM_COMMIT | MEM_RESERVE,
                PAGE_READWRITE,
            )
        };
        if probe.is_null() {
            return 4096;
        }
        let mut mbi = MEMORY_BASIC_INFORMATION::default();
        let queried = unsafe {
            VirtualQuery(
                probe,
                &mut mbi,
                core::mem::size_of::<MEMORY_BASIC_INFORMATION>(),
            )
        };
        let _ = unsafe { VirtualFree(probe, 0, MEM_RELEASE) };
        if queried != 0 && mbi.RegionSize.is_power_of_two() && mbi.RegionSize >= 4096 {
            mbi.RegionSize
        } else {
            4096
        }
    })
}

#[cfg(all(feature = "std", windows))]
#[allow(unsafe_code)]
fn os_alloc_guarded_region(
    page_size: usize,
    data_len: usize,
    total_len: usize,
) -> Result<GuardedRegion, CtaiError> {
    use windows_sys::Win32::System::Memory::{
        MEM_COMMIT, MEM_RELEASE, MEM_RESERVE, PAGE_NOACCESS, PAGE_PROTECTION_FLAGS, PAGE_READWRITE,
        VirtualAlloc, VirtualFree, VirtualLock, VirtualProtect,
    };

    // SAFETY: Requests a fresh anonymous page-aligned RW allocation of `total_len` bytes.
    let raw = unsafe {
        VirtualAlloc(
            core::ptr::null(),
            total_len,
            MEM_COMMIT | MEM_RESERVE,
            PAGE_READWRITE,
        )
    };
    if raw.is_null() {
        return Err(CtaiError::PolicyViolation);
    }
    let base = raw.cast::<u8>();

    let mut old_protect: PAGE_PROTECTION_FLAGS = 0;
    // SAFETY: Leading guard page `[base .. base + page_size)` lies strictly within `total_len`.
    let lead_ok =
        unsafe { VirtualProtect(base.cast(), page_size, PAGE_NOACCESS, &mut old_protect) };
    if lead_ok == 0 {
        // SAFETY: `base` came from `VirtualAlloc`; `MEM_RELEASE` requires `dwSize == 0`.
        let _ = unsafe { VirtualFree(base.cast(), 0, MEM_RELEASE) };
        return Err(CtaiError::PolicyViolation);
    }

    // SAFETY: `page_size + data_len + page_size == total_len`, so `trailing` is the final page.
    let trailing = unsafe { base.add(page_size + data_len) };
    // SAFETY: Trailing guard page `[trailing .. trailing + page_size)` lies within `total_len`.
    let trail_ok =
        unsafe { VirtualProtect(trailing.cast(), page_size, PAGE_NOACCESS, &mut old_protect) };
    if trail_ok == 0 {
        // SAFETY: `base` came from `VirtualAlloc`; `MEM_RELEASE` requires `dwSize == 0`.
        let _ = unsafe { VirtualFree(base.cast(), 0, MEM_RELEASE) };
        return Err(CtaiError::PolicyViolation);
    }

    // SAFETY: `[data_ptr .. data_ptr + data_len)` is the live RW data page range.
    let data_ptr = unsafe { base.add(page_size) };
    // SAFETY: Best-effort lock on committed RW pages; failure leaves `is_locked == false`.
    let is_locked = unsafe { VirtualLock(data_ptr.cast(), data_len) } != 0;

    Ok(GuardedRegion {
        base,
        total_len,
        data_offset: page_size,
        data_len,
        is_locked,
    })
}

#[cfg(all(feature = "std", windows))]
#[allow(unsafe_code)]
fn os_free_guarded_region(base: *mut u8, _total_len: usize) {
    // SAFETY: `base` was allocated via `VirtualAlloc` and is released once on drop (`dwSize == 0`).
    let _ = unsafe {
        windows_sys::Win32::System::Memory::VirtualFree(
            base.cast(),
            0,
            windows_sys::Win32::System::Memory::MEM_RELEASE,
        )
    };
}

#[cfg(all(feature = "std", unix))]
#[allow(unsafe_code)]
fn os_page_size() -> usize {
    // SAFETY: `sysconf(_SC_PAGESIZE)` is a standard thread-safe POSIX query.
    let raw = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    if raw > 0 {
        let ps = raw as usize;
        if ps.is_power_of_two() && ps >= 4096 {
            return ps;
        }
    }
    4096
}

#[cfg(all(feature = "std", unix))]
#[allow(unsafe_code)]
fn os_alloc_guarded_region(
    page_size: usize,
    data_len: usize,
    total_len: usize,
) -> Result<GuardedRegion, CtaiError> {
    // SAFETY: Requests a fresh anonymous private page-aligned RW mapping of `total_len` bytes.
    let raw = unsafe {
        libc::mmap(
            core::ptr::null_mut(),
            total_len,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_PRIVATE | libc::MAP_ANON,
            -1,
            0,
        )
    };
    if raw == libc::MAP_FAILED || raw.is_null() {
        return Err(CtaiError::PolicyViolation);
    }
    let base = raw.cast::<u8>();

    // SAFETY: Leading guard page `[base .. base + page_size)` is page-aligned within `total_len`.
    if unsafe { libc::mprotect(base.cast(), page_size, libc::PROT_NONE) } != 0 {
        // SAFETY: `base` and `total_len` match the exact `mmap` allocation.
        let _ = unsafe { libc::munmap(base.cast(), total_len) };
        return Err(CtaiError::PolicyViolation);
    }

    // SAFETY: `page_size + data_len + page_size == total_len`, so `trailing` is the final page.
    let trailing = unsafe { base.add(page_size + data_len) };
    // SAFETY: Trailing guard page `[trailing .. trailing + page_size)` is page-aligned.
    if unsafe { libc::mprotect(trailing.cast(), page_size, libc::PROT_NONE) } != 0 {
        // SAFETY: `base` and `total_len` match the exact `mmap` allocation.
        let _ = unsafe { libc::munmap(base.cast(), total_len) };
        return Err(CtaiError::PolicyViolation);
    }

    // SAFETY: `[data_ptr .. data_ptr + data_len)` is the dedicated page-aligned RW data region.
    let data_ptr = unsafe { base.add(page_size) };

    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        // SAFETY: Dedicated page-aligned `mmap` data pages safely accept `MADV_DONTDUMP` and
        // `MADV_WIPEONFORK` without affecting any unrelated stack or heap allocations.
        let _ = unsafe { libc::madvise(data_ptr.cast(), data_len, libc::MADV_DONTDUMP) };
        let _ = unsafe { libc::madvise(data_ptr.cast(), data_len, libc::MADV_WIPEONFORK) };
    }
    #[cfg(target_os = "freebsd")]
    {
        // SAFETY: Dedicated page-aligned `mmap` data pages safely accept `MADV_NOCORE` and `INHERIT_ZERO`.
        let _ = unsafe { libc::madvise(data_ptr.cast(), data_len, libc::MADV_NOCORE) };
        let _ = unsafe { libc::minherit(data_ptr.cast(), data_len, libc::INHERIT_ZERO) };
    }
    #[cfg(any(target_os = "openbsd", target_os = "netbsd"))]
    {
        // SAFETY: Dedicated page-aligned `mmap` data pages safely accept `MAP_INHERIT_ZERO`.
        let _ = unsafe { libc::minherit(data_ptr.cast(), data_len, libc::MAP_INHERIT_ZERO) };
    }
    #[cfg(any(target_os = "macos", target_os = "ios"))]
    {
        // SAFETY: Dedicated page-aligned `mmap` data pages safely accept `MADV_ZERO_WIRED_PAGES`.
        let _ = unsafe { libc::madvise(data_ptr.cast(), data_len, libc::MADV_ZERO_WIRED_PAGES) };
    }

    // SAFETY: Best-effort `mlock` on dedicated data pages; low `RLIMIT_MEMLOCK` falls back cleanly.
    let is_locked = unsafe { libc::mlock(data_ptr.cast(), data_len) } == 0;

    Ok(GuardedRegion {
        base,
        total_len,
        data_offset: page_size,
        data_len,
        is_locked,
    })
}

#[cfg(all(feature = "std", unix))]
#[allow(unsafe_code)]
fn os_free_guarded_region(base: *mut u8, total_len: usize) {
    // SAFETY: `base` and `total_len` match the exact `mmap` allocation and are unmapped once.
    let _ = unsafe { libc::munmap(base.cast(), total_len) };
}

#[cfg(all(feature = "std", not(any(windows, unix))))]
fn os_page_size() -> usize {
    4096
}

#[cfg(all(feature = "std", not(any(windows, unix))))]
fn os_alloc_guarded_region(
    _page_size: usize,
    _data_len: usize,
    _total_len: usize,
) -> Result<GuardedRegion, CtaiError> {
    Err(CtaiError::PolicyViolation)
}

#[cfg(all(feature = "std", not(any(windows, unix))))]
fn os_free_guarded_region(_base: *mut u8, _total_len: usize) {}

#[cfg(all(feature = "std", unix))]
fn unix_fork_generation() -> u64 {
    use core::sync::atomic::{AtomicU64, Ordering};
    use std::sync::Once;

    static FORK_GEN: AtomicU64 = AtomicU64::new(0);
    static REGISTER: Once = Once::new();

    extern "C" fn on_child_fork() {
        FORK_GEN.fetch_add(1, Ordering::SeqCst);
    }

    REGISTER.call_once(|| {
        #[allow(unsafe_code)]
        // SAFETY: `on_child_fork` is async-signal-safe (single atomic increment).
        let _ = unsafe { libc::pthread_atfork(None, None, Some(on_child_fork)) };
    });

    FORK_GEN.load(Ordering::SeqCst)
}

#[cfg(all(feature = "std", not(unix)))]
#[inline]
fn unix_fork_generation() -> u64 {
    0
}

#[cfg(target_arch = "aarch64")]
#[inline]
fn cpu_supports_dit() -> bool {
    #[cfg(feature = "std")]
    {
        std::arch::is_aarch64_feature_detected!("dit")
    }
    #[cfg(not(feature = "std"))]
    {
        cfg!(target_feature = "dit")
    }
}

#[cfg(target_arch = "aarch64")]
#[allow(unsafe_code)]
#[inline]
fn aarch64_enable_dit() -> u64 {
    let mut prev: u64;
    // SAFETY: Caller verified `FEAT_DIT` support before executing `mrs`/`msr` on `S3_3_C4_C2_5`.
    // `nomem` is intentionally omitted so LLVM cannot hoist or sink secret memory loads/stores across
    // the `PSTATE.DIT` enable barrier.
    unsafe {
        core::arch::asm!(
            "mrs {prev}, S3_3_C4_C2_5",
            "msr S3_3_C4_C2_5, {one}",
            prev = out(reg) prev,
            one = in(reg) (1u64 << 24),
            options(nostack, preserves_flags)
        );
    }
    prev
}

#[cfg(target_arch = "aarch64")]
#[allow(unsafe_code)]
#[inline]
fn aarch64_restore_dit(prev: u64) {
    // SAFETY: `prev` was read from `PSTATE.DIT` (`S3_3_C4_C2_5`) on this CPU supporting `FEAT_DIT`.
    // `nomem` is intentionally omitted so LLVM cannot reorder secret accesses past `PSTATE.DIT` restore.
    unsafe {
        core::arch::asm!(
            "msr S3_3_C4_C2_5, {prev}",
            prev = in(reg) prev,
            options(nostack, preserves_flags)
        );
    }
}

#[cfg(all(test, feature = "std"))]
mod tests {
    use zeroize::{Zeroize, ZeroizeOnDrop};

    use super::*;

    static CANARY_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}

    #[derive(Clone, Copy, Zeroize)]
    struct MultiPageSecret([u64; 1024]);

    #[allow(unsafe_code)]
    // SAFETY: `MultiPageSecret` wraps `[u64; 1024]`, which is `Copy` and all-zero valid.
    unsafe impl ZeroValidSecret for MultiPageSecret {}

    #[test]
    fn guarded_secret_box_roundtrip_mutation_canary_and_zeroize_on_drop() -> Result<(), CtaiError> {
        assert_zeroize_on_drop::<GuardedSecretBox<[u8; 64]>>();

        let mut secret = GuardedSecretBox::<[u8; 64]>::try_new([0x42u8; 64])?;
        assert_eq!(secret.try_as_ref()?, &[0x42u8; 64]);
        assert!(secret.canary_intact());
        let _locked = secret.is_memory_locked();

        secret.try_as_mut()?.fill(0xA5);
        if let Some(first) = secret.try_as_mut()?.first_mut() {
            *first = 0x19;
        }
        assert_eq!(secret.try_as_ref()?.first().copied(), Some(0x19));
        assert_eq!(secret.try_as_ref()?.last().copied(), Some(0xA5));
        assert!(secret.canary_intact());

        drop(secret);
        Ok(())
    }

    #[test]
    fn guarded_secret_box_distinct_os_pages_isolate_sibling_unlocks() -> Result<(), CtaiError> {
        let box_a = GuardedSecretBox::<[u8; 64]>::try_new([0x11u8; 64])?;
        let box_b = GuardedSecretBox::<[u8; 64]>::try_new([0x22u8; 64])?;

        let page_size = os_page_size();
        assert!(page_size.is_power_of_two());
        assert!(page_size >= 4096);

        let ptr_a = (box_a.try_as_ref()? as *const [u8; 64]) as usize;
        let ptr_b = (box_b.try_as_ref()? as *const [u8; 64]) as usize;
        assert_ne!(ptr_a / page_size, ptr_b / page_size);
        assert_ne!(ptr_a & !(page_size - 1), ptr_b & !(page_size - 1));

        let b_locked_before = box_b.is_memory_locked();
        assert!(box_a.canary_intact());
        assert!(box_b.canary_intact());

        drop(box_a);

        // Dropping Box A MUST NEVER unlock or disturb Box B
        assert!(box_b.canary_intact());
        assert_eq!(box_b.try_as_ref()?, &[0x22u8; 64]);
        assert_eq!(box_b.is_memory_locked(), b_locked_before);

        drop(box_b);
        Ok(())
    }

    #[test]
    fn guarded_secret_box_supports_aligned_and_multi_page_types() -> Result<(), CtaiError> {
        let mut payload = MultiPageSecret([0x55AA_33CC_7788_9900u64; 1024]);
        let mut boxed = GuardedSecretBox::try_from_mut(&mut payload)?;
        assert_eq!(payload.0, [0u64; 1024]);

        let page_size = os_page_size();
        let addr = (boxed.try_as_ref()? as *const MultiPageSecret) as usize;
        assert_eq!(addr & (core::mem::align_of::<MultiPageSecret>() - 1), 0);
        // Right-aligned flush against trailing guard page
        assert_eq!(
            (addr + core::mem::size_of::<MultiPageSecret>()) & (page_size - 1),
            0
        );
        assert!(boxed.canary_intact());
        assert_eq!(
            boxed.try_as_ref()?.0.first().copied(),
            Some(0x55AA_33CC_7788_9900u64)
        );
        if let Some(last) = boxed.try_as_mut()?.0.last_mut() {
            *last = 0xDEAD_BEEF_CAFE_BABEu64;
        }
        assert_eq!(
            boxed.try_as_ref()?.0.last().copied(),
            Some(0xDEAD_BEEF_CAFE_BABEu64)
        );
        assert!(boxed.canary_intact());

        drop(boxed);
        Ok(())
    }

    #[test]
    fn set_process_undumpable_returns_expected_platform_status() {
        let status = set_process_undumpable();
        #[cfg(windows)]
        assert!(!status);
        #[cfg(not(windows))]
        let _ = status;
    }

    #[test]
    fn guarded_secret_box_detects_pre_payload_canary_tamper_and_handles_zst()
    -> Result<(), CtaiError> {
        let _lock = CANARY_TEST_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());

        #[derive(Clone, Copy, Zeroize)]
        struct EmptySecret;

        #[allow(unsafe_code)]
        // SAFETY: Zero-sized unit struct is `Copy` (`!needs_drop`) and trivially all-zero valid.
        unsafe impl ZeroValidSecret for EmptySecret {}

        let zst_box = GuardedSecretBox::try_new(EmptySecret)?;
        assert!(zst_box.canary_intact());
        drop(zst_box);

        let before = guarded_canary_violation_count();
        let secret = GuardedSecretBox::<[u8; 64]>::try_new([0x33u8; 64])?;
        assert!(secret.canary_intact());
        #[allow(unsafe_code)]
        // SAFETY: `canary_ptr` points to the live 16-byte RW canary inside `secret.region`.
        unsafe {
            let canary_byte = secret.canary_ptr.as_ptr().cast::<u8>();
            *canary_byte ^= 0x01;
        }
        assert!(!secret.canary_intact());
        drop(secret);
        assert_eq!(guarded_canary_violation_count(), before + 1);
        Ok(())
    }

    #[test]
    fn dit_guard_is_neither_send_nor_sync() {
        trait Fallback {
            const IS_IMPL: bool = false;
        }
        struct CheckSend<T: ?Sized>(core::marker::PhantomData<T>);
        impl<T: ?Sized> Fallback for CheckSend<T> {}
        impl<T: Send + ?Sized> CheckSend<T> {
            const IS_IMPL: bool = true;
        }

        struct CheckSync<T: ?Sized>(core::marker::PhantomData<T>);
        impl<T: ?Sized> Fallback for CheckSync<T> {}
        impl<T: Sync + ?Sized> CheckSync<T> {
            const IS_IMPL: bool = true;
        }

        const {
            assert!(CheckSend::<u8>::IS_IMPL);
            assert!(CheckSync::<u8>::IS_IMPL);
            assert!(!CheckSend::<DitGuard>::IS_IMPL);
            assert!(!CheckSync::<DitGuard>::IS_IMPL);
        }
    }

    #[test]
    fn guarded_secret_box_try_access_fork_epoch_and_canary_violation_counter()
    -> Result<(), CtaiError> {
        let _lock = CANARY_TEST_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());

        let mut secret = GuardedSecretBox::<[u8; 32]>::try_new([0x77u8; 32])?;
        assert!(!secret.is_fork_wiped());
        assert_eq!(secret.try_as_ref()?, &[0x77u8; 32]);
        if let Some(first) = secret.try_as_mut()?.first_mut() {
            *first = 0x99;
        }
        assert_eq!(secret.try_as_ref()?.first().copied(), Some(0x99));
        assert_eq!(secret.into_verified_drop(), Ok(()));

        // Canary tamper rejects try_as_ref, try_as_mut, into_verified_drop, and increments counter on drop
        let before = guarded_canary_violation_count();
        let mut tampered = GuardedSecretBox::<[u8; 32]>::try_new([0x55u8; 32])?;
        #[allow(unsafe_code)]
        // SAFETY: `canary_ptr` points to the live 16-byte RW canary inside `tampered.region`.
        unsafe {
            *tampered.canary_ptr.as_ptr().cast::<u8>() ^= 0xFF;
        }
        assert_eq!(tampered.try_as_ref(), Err(CtaiError::FaultDetected));
        assert_eq!(tampered.try_as_mut(), Err(CtaiError::FaultDetected));
        assert_eq!(tampered.into_verified_drop(), Err(CtaiError::FaultDetected));
        assert_eq!(guarded_canary_violation_count(), before + 1);

        // Simulated fork epoch mismatch fails closed without counting as canary tamper on drop
        let before_fork = guarded_canary_violation_count();
        let mut forked = GuardedSecretBox::<[u8; 32]>::try_new([0x22u8; 32])?;
        forked.fork_epoch = (forked.fork_epoch.0.wrapping_add(1), forked.fork_epoch.1);
        assert!(forked.is_fork_wiped());
        assert_eq!(forked.try_as_ref(), Err(CtaiError::FaultDetected));
        assert_eq!(forked.try_as_mut(), Err(CtaiError::FaultDetected));
        assert_eq!(forked.into_verified_drop(), Err(CtaiError::FaultDetected));
        assert_eq!(guarded_canary_violation_count(), before_fork);
        Ok(())
    }

    #[test]
    fn guarded_secret_box_does_not_implement_deref_or_deref_mut() {
        trait Fallback {
            const IS_IMPL: bool = false;
        }
        struct CheckDeref<T: ?Sized>(core::marker::PhantomData<T>);
        impl<T: ?Sized> Fallback for CheckDeref<T> {}
        impl<T: core::ops::Deref + ?Sized> CheckDeref<T> {
            const IS_IMPL: bool = true;
        }

        struct CheckDerefMut<T: ?Sized>(core::marker::PhantomData<T>);
        impl<T: ?Sized> Fallback for CheckDerefMut<T> {}
        impl<T: core::ops::DerefMut + ?Sized> CheckDerefMut<T> {
            const IS_IMPL: bool = true;
        }

        const {
            assert!(CheckDeref::<std::boxed::Box<u8>>::IS_IMPL);
            assert!(CheckDerefMut::<std::boxed::Box<u8>>::IS_IMPL);
            assert!(!CheckDeref::<GuardedSecretBox<[u8; 32]>>::IS_IMPL);
            assert!(!CheckDerefMut::<GuardedSecretBox<[u8; 32]>>::IS_IMPL);
        }
    }

    #[test]
    fn guarded_secret_box_try_new_with_initializes_in_place_and_wipes_on_error()
    -> Result<(), CtaiError> {
        let _lock = CANARY_TEST_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let before = guarded_canary_violation_count();

        let boxed = GuardedSecretBox::<[u8; 64]>::try_new_with(|slot| {
            // Fresh guarded page must be zero-initialized prior to caller population.
            assert_eq!(*slot, [0u8; 64]);
            for (i, b) in slot.iter_mut().enumerate() {
                *b = (i as u8).wrapping_add(1);
            }
            Ok(())
        })?;
        assert!(boxed.canary_intact());
        let observed = boxed.try_as_ref()?;
        assert_eq!(observed.first().copied(), Some(1));
        assert_eq!(observed.last().copied(), Some(64));
        assert_eq!(boxed.into_verified_drop(), Ok(()));

        // Returning an error from `init` must fail closed and drop/wipe the guarded mapping cleanly.
        let failed = GuardedSecretBox::<[u8; 64]>::try_new_with(|slot| {
            slot.fill(0xEE);
            Err(CtaiError::EntropyFailure)
        });
        assert!(matches!(failed, Err(CtaiError::EntropyFailure)));
        assert_eq!(guarded_canary_violation_count(), before);
        Ok(())
    }

    #[test]
    fn guarded_secret_box_try_from_mut_scrubs_source_on_success_and_error() -> Result<(), CtaiError>
    {
        let mut src = [0xABu8; 64];
        let boxed = GuardedSecretBox::try_from_mut(&mut src)?;
        // Caller's buffer MUST be scrubbed to all-zero on success.
        assert_eq!(src, [0u8; 64]);
        assert_eq!(boxed.try_as_ref()?, &[0xABu8; 64]);
        assert_eq!(boxed.into_verified_drop(), Ok(()));

        // Over-aligned type (> OS page size) forces allocation failure; source MUST still be zeroized!
        #[repr(align(131_072))]
        #[derive(Clone, Copy, Zeroize)]
        struct OverAlignedSecret([u8; 64]);

        #[allow(unsafe_code)]
        // SAFETY: Wraps `[u8; 64]`, which is `Copy` (`!needs_drop`) and all-zero valid.
        unsafe impl ZeroValidSecret for OverAlignedSecret {}

        let mut over = std::boxed::Box::new(OverAlignedSecret([0xCDu8; 64]));
        let err = GuardedSecretBox::try_from_mut(&mut *over);
        assert!(matches!(err, Err(CtaiError::InvalidKeyLength)));
        assert_eq!(over.0, [0u8; 64]);
        Ok(())
    }
}
