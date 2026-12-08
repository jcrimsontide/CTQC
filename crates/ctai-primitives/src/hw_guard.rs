//! Hardware & OS side-channel/memory guards (`SPEC.md` §3, `ADR-004`).
//!
//! This is the **sole module** in `ctai-primitives` permitted to invoke narrow OS FFI
//! (`VirtualLock`/`VirtualUnlock` on Windows, `mlock`/`munlock`/`pthread_atfork` on Unix)
//! and runtime-guarded ARMv8.4 `FEAT_DIT` (`PSTATE.DIT`) instructions. Every `unsafe`
//! block carries an explicit `// SAFETY:` justification.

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

/// RAII guard that locks a secret byte slice against OS swap-to-disk and zeroizes it on drop.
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

/// RAII guard for ARMv8.4 Data Independent Timing (`PSTATE.DIT`), mitigating DMP/GoFetch.
///
/// Guarded strictly by runtime `FEAT_DIT` detection under `std` (or compile-time
/// `target_feature = "dit"` under `#![no_std]`) so older ARMv8.0–v8.3 CPUs never trap
/// with `SIGILL` (`ADR-004`). Zero-cost no-op on non-`aarch64` targets.
pub struct DitGuard {
    #[cfg(target_arch = "aarch64")]
    previous_dit: Option<u64>,
    #[cfg(not(target_arch = "aarch64"))]
    _private: (),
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
                };
            }
            Self { previous_dit: None }
        }
        #[cfg(not(target_arch = "aarch64"))]
        {
            Self { _private: () }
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
