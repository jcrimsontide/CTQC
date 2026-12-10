//! C ABI types, constants, status-code conversion, and buffer/policy helpers.

#![forbid(unsafe_code)]

use core::marker::{PhantomData, PhantomPinned};
use core::ptr;

use ctai_envelope::RecipientMode;
use ctai_primitives::{CtaiError, MinimumPolicy};
use zeroize::Zeroize;

/// `0x0101`: `X448 + ML-KEM-1024 + HQC-256 | ML-DSA-87 + SLH-DSA-256s | AES-256-GCM-SIV + RtC-384`.
pub const CTAI_SUITE_SOVEREIGN_MAX_HQC: u16 = 0x0101;
/// `0x0102` (Interim Default): `X448 + ML-KEM-1024 + FrodoKEM-1344-SHAKE | ML-DSA-87 + SLH-DSA-256f | XChaCha20-SIV + RtC-384`.
pub const CTAI_SUITE_SOVEREIGN_MAX_FRODO: u16 = 0x0102;
/// `0x0103`: `X25519 + ML-KEM-1024 + HQC-256 | ML-DSA-87 + Ed25519 | XChaCha20-Poly1305 + RtC-384` (Non-MRAE).
pub const CTAI_SUITE_SOVEREIGN_BALANCED: u16 = 0x0103;
/// `0x0201`: `IETF X-Wing | RFC 10073 ML-DSA-65 + Ed25519 | AES-256-GCM-SIV + RtC-384`.
pub const CTAI_SUITE_INTEROP_XWING: u16 = 0x0201;
/// `0x0301` (Opt-In): `NSA CNSA 2.0 Strict — ML-KEM-1024 | ML-DSA-87 | AES-256-GCM`.
pub const CTAI_SUITE_CNSA2_STRICT: u16 = 0x0301;
/// `0x0112`: `X448 + ML-KEM-1024 + FrodoKEM-1344-SHAKE | ML-DSA-87 + SLH-DSA-256f | AES-256-GCM-SIV + TurboSHAKE256 RtC-384`.
pub const CTAI_SUITE_SOVEREIGN_TURBO_MRAE: u16 = 0x0112;
/// `0x0113`: `X448 + ML-KEM-1024 + FrodoKEM-1344-SHAKE | ML-DSA-87 + SLH-DSA-256f | XChaCha20-TurboSIV + TurboSHAKE256 RtC-384`.
pub const CTAI_SUITE_SOVEREIGN_TURBO_SW_MRAE: u16 = 0x0113;
/// `0x0114` (Opt-In HFT Stream): `X448 + ML-KEM-1024 + FrodoKEM-1344-SHAKE | ML-DSA-87 + SLH-DSA-256f | AEGIS-256 + TurboSHAKE256 CTX-384`.
pub const CTAI_SUITE_SOVEREIGN_STREAM_AEGIS: u16 = 0x0114;
/// Default sovereign suite identifier (interim `0x0102`).
pub const CTAI_SUITE_DEFAULT: u16 = CTAI_SUITE_SOVEREIGN_MAX_FRODO;

/// Interim default sovereign policy preset: accepts `0x0102` and `0x0101`.
pub const CTAI_POLICY_SOVEREIGN_MAX: u32 = 0;
/// Strict non-lattice PQ policy preset: accepts `0x0101`.
pub const CTAI_POLICY_SOVEREIGN_MAX_NON_LATTICE: u32 = 1;
/// Explicit IETF interop policy preset: accepts `0x0201` (and stronger MRAE suites).
pub const CTAI_POLICY_INTEROP_XWING: u32 = 2;
/// Explicit NSA CNSA 2.0 opt-in policy preset: permits `0x0301`.
pub const CTAI_POLICY_CNSA2_STRICT_OPT_IN: u32 = 3;
/// Explicit non-MRAE opt-in policy preset: permits `0x0103` (`CTAI-Sovereign-Balanced`).
pub const CTAI_POLICY_SOVEREIGN_BALANCED_NON_MRAE: u32 = 4;
/// Explicit opt-in high-frequency streaming/session policy preset: permits `0x0114` (`AEGIS-256 + CTX-384`).
pub const CTAI_POLICY_SOVEREIGN_STREAM_HFT: u32 = 5;
/// Strict `ctqc.prod.v1` sovereign allowlist preset: accepts ONLY `0x0102` over `0x01`–`0x04`.
pub const CTAI_POLICY_PRODUCTION_V1_SOVEREIGN: u32 = 6;
/// Strict `ctqc.prod.v1` compact allowlist preset: accepts ONLY `0x0201` over `0x01`–`0x04`.
pub const CTAI_POLICY_PRODUCTION_V1_COMPACT: u32 = 7;
/// Strict `ctqc.prod.v1` allowlist preset: accepts ONLY `{0x0102, 0x0201}` over `0x01`–`0x04`.
pub const CTAI_POLICY_PRODUCTION_V1_ANY: u32 = 8;

/// Multi-recipient mode emitting unlinkable KMAC256 routing hints.
pub const CTAI_RECIPIENT_ROUTING_HINT: u32 = 0;
/// Multi-recipient mode emitting all-zero recipient tags (`0x00^16`).
pub const CTAI_RECIPIENT_ANONYMOUS: u32 = 1;

/// Envelope type `0x01 = SingleRecip`.
pub const CTAI_ENV_SINGLE_RECIP: u8 = 0x01;
/// Envelope type `0x02 = MultiRecip`.
pub const CTAI_ENV_MULTI_RECIP: u8 = 0x02;
/// Envelope type `0x03 = Signed`.
pub const CTAI_ENV_SIGNED: u8 = 0x03;
/// Envelope type `0x04 = StreamChunk`.
pub const CTAI_ENV_STREAM_CHUNK: u8 = 0x04;
/// Envelope type `0x05 = SessionChannel`.
pub const CTAI_ENV_SESSION_CHANNEL: u8 = 0x05;
/// Envelope type `0x07 = MerkleBatchSigned`.
pub const CTAI_ENV_MERKLE_BATCH_SIGNED: u8 = 0x07;
/// Envelope type `0x08 = SeekableArchive`.
pub const CTAI_ENV_SEEKABLE_ARCHIVE: u8 = 0x08;

/// Flag bit 2 (`0x0004`): Sign-then-Encrypt (`StE`) inner sender signature.
pub const CTAI_FLAG_ATTACHED_SIG: u16 = 0x0004;
/// Flag bit 0 (`0x0001`): detached signature (`0x03 = Signed` ONLY).
pub const CTAI_FLAG_DETACHED_SIG: u16 = 0x0001;

/// Fixed private seed length in bytes for both KEM and signature seeds.
pub const CTAI_SEED_BYTES: usize = 64;
/// Minimum symmetric `Key Phase` rotation threshold for `0x05 = SessionChannel` (`64` frames).
pub const CTAI_SESSION_KEY_PHASE_MIN: u64 = 64;
/// Maximum symmetric `Key Phase` rotation threshold for `0x05 = SessionChannel` (`1,048,576` frames).
pub const CTAI_SESSION_KEY_PHASE_MAX: u64 = 1_048_576;
/// Maximum number of leaves signed in a single `0x07 = MerkleBatchSigned` batch (`65,536`).
pub const CTAI_MAX_MERKLE_BATCH_LEAVES: usize = 65_536;
/// Maximum aggregate leaf byte length across a single `0x07 = MerkleBatchSigned` batch (`256 MiB`).
pub const CTAI_MAX_MERKLE_AGGREGATE_BYTES: usize = 256 * 1024 * 1024;
/// Custom `CTAI-CTX-v1` context schema kind (requires `schema_version >= 1`).
pub const CTAI_CTX_SCHEMA_CUSTOM: u16 = 0;
/// Standard enterprise object-storage `CTAI-CTX-v1` context schema (`schema_version == 1`).
pub const CTAI_CTX_SCHEMA_STANDARD_OBJECT_V1: u16 = 1;
/// Standard enterprise RPC `CTAI-CTX-v1` context schema (`schema_version == 1`, mandatory expiry).
pub const CTAI_CTX_SCHEMA_STANDARD_RPC_V1: u16 = 2;
/// Default memory staging cap for `CtaiAtomicStreamOpener` (`64 MiB`).
pub const CTAI_DEFAULT_ATOMIC_STREAM_MAX_BYTES: usize = 64 * 1024 * 1024;

/// Operation succeeded.
pub const CTAI_OK: i32 = 0;
/// Cryptographic authentication or verification failed.
pub const CTAI_ERR_AUTHENTICATION_FAILED: i32 = -1;
/// Caller policy rejected the suite, recipient mode, or signature requirement.
pub const CTAI_ERR_POLICY_VIOLATION: i32 = -2;
/// Key epoch is older than `min_key_epoch` or mismatches envelope epoch.
pub const CTAI_ERR_KEY_EPOCH_EXPIRED: i32 = -3;
/// Malformed wire header, unsupported version, invalid TLV, or trailing bytes.
pub const CTAI_ERR_MALFORMED_HEADER: i32 = -4;
/// Invalid key or seed byte length.
pub const CTAI_ERR_INVALID_KEY_LENGTH: i32 = -5;
/// Streaming sequence, post-final, truncation, or byte-limit violation.
pub const CTAI_ERR_STREAM_STATE_VIOLATION: i32 = -6;
/// OS entropy or DRBG failure.
pub const CTAI_ERR_ENTROPY_FAILURE: i32 = -7;
/// Computational fault detected during verify-after-sign or dual execution.
pub const CTAI_ERR_FAULT_DETECTED: i32 = -8;
/// Required pointer argument was `NULL`.
pub const CTAI_ERR_NULL_POINTER: i32 = -9;
/// Invalid scalar/enum argument (unknown `suite_id`, `preset`, or `recipient_mode`).
pub const CTAI_ERR_INVALID_ARGUMENT: i32 = -10;
/// An unexpected Rust panic was caught at the FFI boundary.
pub const CTAI_ERR_INTERNAL_PANIC: i32 = -11;
/// Caller-provided output buffer is smaller than the required output byte length.
pub const CTAI_ERR_BUFFER_TOO_SMALL: i32 = -12;

/// Heap-owned byte buffer allocated by Rust. Must be freed via `ctai_buffer_free`.
#[repr(C)]
#[derive(Debug)]
pub struct CtaiBuffer {
    /// Pointer to heap-allocated buffer (`NULL` when empty).
    pub ptr: *mut u8,
    /// Valid byte length in `[0..=cap]`.
    pub len: usize,
    /// Full heap allocation capacity in bytes.
    pub cap: usize,
}

impl CtaiBuffer {
    /// Returns a zeroed empty buffer `{ NULL, 0, 0 }`.
    #[inline]
    pub const fn empty() -> Self {
        Self {
            ptr: ptr::null_mut(),
            len: 0,
            cap: 0,
        }
    }

    /// Transfers ownership of `v` into a `CtaiBuffer` without copying.
    ///
    /// Empty vectors are zeroized across `[0..cap]` and dropped immediately, returning `{ NULL, 0, 0 }`.
    pub fn from_vec(mut v: Vec<u8>) -> Self {
        if v.is_empty() {
            zeroize_full_vec(&mut v);
            return Self::empty();
        }
        let (ptr, len, cap) = v.into_raw_parts();
        Self { ptr, len, cap }
    }
}

impl Default for CtaiBuffer {
    fn default() -> Self {
        Self::empty()
    }
}

/// Non-owning read-only byte slice passed into FFI calls (e.g., recipient EK array).
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct CtaiByteSlice {
    /// Pointer to read-only caller memory (may be `NULL` only when `len == 0`).
    pub ptr: *const u8,
    /// Byte length of the slice.
    pub len: usize,
}

/// Non-owning read-only `CTAI-CTX-v1` context key/value entry passed into
/// `ctai_context_encode_canonical`.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct CtaiContextEntry {
    /// UTF-8 key bytes (must be non-null and non-empty).
    pub key: *const u8,
    /// Byte length of `key`.
    pub key_len: usize,
    /// Opaque value bytes (must be non-null and non-empty).
    pub val: *const u8,
    /// Byte length of `val`.
    pub val_len: usize,
}

/// Symmetric minimum security policy enforced on both seal and open.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CtaiPolicy {
    /// Policy preset (`CTAI_POLICY_*`, `0..=8`).
    pub preset: u32,
    /// Minimum accepted key rotation epoch.
    pub min_key_epoch: u32,
    /// Non-zero requires an attached `StE` sender signature verified against a trusted key.
    pub require_sender_signature: u8,
    /// Reserved alignment padding bytes.
    pub _reserved: [u8; 3],
}

/// Parsed cleartext header metadata from `ctai_inspect_header`.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CtaiHeaderInfo {
    /// Wire suite identifier (`CTAI_SUITE_*`).
    pub suite_id: u16,
    /// Envelope type (`CTAI_ENV_*`).
    pub envelope_type: u8,
    /// Explicit ABI alignment padding byte (`0`).
    pub _pad0: u8,
    /// Validated wire header flags.
    pub flags: u16,
    /// Explicit ABI alignment padding bytes (`0`).
    pub _pad1: u16,
    /// Wire-declared key rotation epoch.
    pub key_epoch: u32,
}

impl CtaiHeaderInfo {
    /// Returns a zero-initialized `CtaiHeaderInfo`.
    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            suite_id: 0,
            envelope_type: 0,
            _pad0: 0,
            flags: 0,
            _pad1: 0,
            key_epoch: 0,
        }
    }
}

/// Opaque stateful stream sealer handle (`0x04 StreamChunk`).
#[repr(C)]
pub struct CtaiStreamSealer {
    _private: [u8; 0],
    _pinned: PhantomData<(*mut u8, PhantomPinned)>,
}

/// Opaque stateful stream opener handle (`0x04 StreamChunk`).
#[repr(C)]
pub struct CtaiStreamOpener {
    _private: [u8; 0],
    _pinned: PhantomData<(*mut u8, PhantomPinned)>,
}

/// Opaque pre-expanded KEM decapsulation key handle (immutable, thread-safe, `ZeroizeOnDrop`).
#[repr(C)]
pub struct CtaiExpandedKemKey {
    _private: [u8; 0],
    _pinned: PhantomData<(*mut u8, PhantomPinned)>,
}

/// Opaque pre-prepared signing key handle (immutable, thread-safe, `ZeroizeOnDrop`).
#[repr(C)]
pub struct CtaiPreparedSigKey {
    _private: [u8; 0],
    _pinned: PhantomData<(*mut u8, PhantomPinned)>,
}

/// Opaque half-open `0x05 = SessionChannel` initiator handshake handle (`ZeroizeOnDrop`).
#[repr(C)]
pub struct CtaiSessionPending {
    _private: [u8; 0],
    _pinned: PhantomData<(*mut u8, PhantomPinned)>,
}

/// Opaque bidirectional `0x05 = SessionChannel` handle (`ZeroizeOnDrop`).
#[repr(C)]
pub struct CtaiSessionChannel {
    _private: [u8; 0],
    _pinned: PhantomData<(*mut u8, PhantomPinned)>,
}

/// Opaque pending async PQ PCS rekey handle for `0x05 = SessionChannel` (`ZeroizeOnDrop`).
#[repr(C)]
pub struct CtaiSessionPendingRekey {
    _private: [u8; 0],
    _pinned: PhantomData<(*mut u8, PhantomPinned)>,
}

/// Opaque signed `0x07 = MerkleBatchSigned` batch handle (`ZeroizeOnDrop`).
#[repr(C)]
pub struct CtaiMerkleBatch {
    _private: [u8; 0],
    _pinned: PhantomData<(*mut u8, PhantomPinned)>,
}

/// Opaque authenticated `0x07 = MerkleBatchSigned` Merkle root handle.
#[repr(C)]
pub struct CtaiMerkleVerifiedRoot {
    _private: [u8; 0],
    _pinned: PhantomData<(*mut u8, PhantomPinned)>,
}

/// Opaque atomic complete-stream opener handle (`0x04 StreamChunk`, zeroized on free).
#[repr(C)]
pub struct CtaiAtomicStreamOpener {
    _private: [u8; 0],
    _pinned: PhantomData<(*mut u8, PhantomPinned)>,
}

/// Cryptographically zeroizes the entire backing capacity `[0..v.capacity()]` without reallocating.
pub fn zeroize_full_vec(v: &mut Vec<u8>) {
    let cap = v.capacity();
    if cap > 0 {
        v.resize(cap, 0);
        v.as_mut_slice().zeroize();
    }
    v.clear();
}

/// Maps internal [`CtaiError`] values to the frozen C ABI status codes.
pub const fn status_from_error(err: CtaiError) -> i32 {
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

/// Validates and converts an ABI [`CtaiPolicy`] into [`MinimumPolicy`].
pub fn parse_policy(policy: &CtaiPolicy) -> Result<MinimumPolicy, i32> {
    let exp = ctai_primitives::ExperimentalSuiteAccess::acknowledge_non_v1_profile();
    let out = match policy.preset {
        CTAI_POLICY_SOVEREIGN_MAX => MinimumPolicy::sovereign_max(policy.min_key_epoch, &exp),
        CTAI_POLICY_SOVEREIGN_MAX_NON_LATTICE => {
            MinimumPolicy::sovereign_max_non_lattice(policy.min_key_epoch, &exp)
        }
        CTAI_POLICY_INTEROP_XWING => MinimumPolicy::interop_xwing(policy.min_key_epoch, &exp),
        CTAI_POLICY_CNSA2_STRICT_OPT_IN => {
            MinimumPolicy::cnsa2_strict_opt_in(policy.min_key_epoch, &exp)
        }
        CTAI_POLICY_SOVEREIGN_BALANCED_NON_MRAE => {
            MinimumPolicy::sovereign_max(policy.min_key_epoch, &exp)
                .with_min_pq_sig_families(1)
                .with_require_mrae(false)
        }
        CTAI_POLICY_SOVEREIGN_STREAM_HFT => {
            MinimumPolicy::sovereign_stream_hft(policy.min_key_epoch, &exp)
        }
        CTAI_POLICY_PRODUCTION_V1_SOVEREIGN => {
            MinimumPolicy::production_v1_sovereign(policy.min_key_epoch)
        }
        CTAI_POLICY_PRODUCTION_V1_COMPACT => {
            MinimumPolicy::production_v1_compact(policy.min_key_epoch)
        }
        CTAI_POLICY_PRODUCTION_V1_ANY => MinimumPolicy::production_v1_any(policy.min_key_epoch),
        _ => return Err(CTAI_ERR_INVALID_ARGUMENT),
    };
    Ok(out.with_require_sender_signature(policy.require_sender_signature != 0))
}

/// Validates and converts an ABI recipient mode constant into [`RecipientMode`].
pub const fn parse_recipient_mode(mode: u32) -> Result<RecipientMode, i32> {
    match mode {
        CTAI_RECIPIENT_ROUTING_HINT => Ok(RecipientMode::RoutingHint),
        CTAI_RECIPIENT_ANONYMOUS => Ok(RecipientMode::Anonymous),
        _ => Err(CTAI_ERR_INVALID_ARGUMENT),
    }
}
