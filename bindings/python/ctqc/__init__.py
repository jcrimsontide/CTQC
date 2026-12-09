"""CTQC Python SDK (``CTAI-PQ-ENV v1``).

Zero-dependency ctypes bindings around the Rust ``ctai-ffi`` C ABI:

* Key generation (``kem_keygen``, ``sig_keygen``) across all 5 suites
* ``0x01 SingleRecip`` Sign-then-Encrypt (``seal`` / ``open_envelope``)
* ``0x02 MultiRecip`` broadcast (``multi_seal`` / ``multi_open``)
* ``0x03 Signed`` attached & detached signatures (``sign`` / ``verify``)
* ``0x04 StreamChunk`` stateful streaming AEAD (``StreamSealer`` / ``StreamOpener``)
* Cleartext header metadata inspection (``inspect_header``)
"""

from __future__ import annotations

import ctypes
import threading
from dataclasses import dataclass
from enum import IntEnum
from typing import Any, Callable, Dict, Iterable, Optional, Type, Union

from ._ffi import (
    CTAI_ENV_MERKLE_BATCH_SIGNED,
    CTAI_ENV_MULTI_RECIP,
    CTAI_ENV_SESSION_CHANNEL,
    CTAI_ENV_SIGNED,
    CTAI_ENV_SINGLE_RECIP,
    CTAI_ENV_STREAM_CHUNK,
    CTAI_ERR_AUTHENTICATION_FAILED,
    CTAI_ERR_BUFFER_TOO_SMALL,
    CTAI_ERR_ENTROPY_FAILURE,
    CTAI_ERR_FAULT_DETECTED,
    CTAI_ERR_INTERNAL_PANIC,
    CTAI_ERR_INVALID_ARGUMENT,
    CTAI_ERR_INVALID_KEY_LENGTH,
    CTAI_ERR_KEY_EPOCH_EXPIRED,
    CTAI_ERR_MALFORMED_HEADER,
    CTAI_ERR_NULL_POINTER,
    CTAI_ERR_POLICY_VIOLATION,
    CTAI_ERR_STREAM_STATE_VIOLATION,
    CTAI_FLAG_ATTACHED_SIG,
    CTAI_FLAG_DETACHED_SIG,
    CTAI_OK,
    CTAI_POLICY_CNSA2_STRICT_OPT_IN,
    CTAI_POLICY_INTEROP_XWING,
    CTAI_POLICY_SOVEREIGN_BALANCED_NON_MRAE,
    CTAI_POLICY_SOVEREIGN_MAX,
    CTAI_POLICY_SOVEREIGN_MAX_NON_LATTICE,
    CTAI_POLICY_SOVEREIGN_STREAM_HFT,
    CTAI_RECIPIENT_ANONYMOUS,
    CTAI_RECIPIENT_ROUTING_HINT,
    CTAI_SEED_BYTES,
    CTAI_SUITE_CNSA2_STRICT,
    CTAI_SUITE_DEFAULT,
    CTAI_SUITE_INTEROP_XWING,
    CTAI_SUITE_SOVEREIGN_BALANCED,
    CTAI_SUITE_SOVEREIGN_MAX_FRODO,
    CTAI_SUITE_SOVEREIGN_MAX_HQC,
    CTAI_SUITE_SOVEREIGN_STREAM_AEGIS,
    CTAI_SUITE_SOVEREIGN_TURBO_MRAE,
    CTAI_SUITE_SOVEREIGN_TURBO_SW_MRAE,
    BufferLike,
    CArgScope,
    CtaiBuffer,
    CtaiByteSlice,
    CtaiExpandedKemKeyHandle,
    CtaiHeaderInfo,
    CtaiPolicy,
    CtaiPreparedSigKeyHandle,
    CtaiStreamOpenerHandle,
    CtaiStreamSealerHandle,
    EMPTY_SLICE_SENTINEL_PTR,
    WritableBufferLike,
    buffer_to_bytes,
    get_lib,
    status_message_from_lib,
    to_c_bytes,
    to_writable_c_bytes,
)

# ---------------------------------------------------------------------------
# Public Constants & Enumerations
# ---------------------------------------------------------------------------

SEED_BYTES: int = CTAI_SEED_BYTES
FLAG_NONE: int = 0x0000
FLAG_ATTACHED_SIG: int = CTAI_FLAG_ATTACHED_SIG
FLAG_DETACHED_SIG: int = CTAI_FLAG_DETACHED_SIG
_MAX_RECIPIENTS: int = 64
_MAX_BATCH_COUNT: int = 65_536


class Suite(IntEnum):
    """Frozen ``CTAI-PQ-ENV v1`` cryptographic suite identifiers."""

    SOVEREIGN_MAX_HQC = CTAI_SUITE_SOVEREIGN_MAX_HQC
    SOVEREIGN_MAX_FRODO = CTAI_SUITE_SOVEREIGN_MAX_FRODO
    DEFAULT = CTAI_SUITE_DEFAULT
    SOVEREIGN_BALANCED = CTAI_SUITE_SOVEREIGN_BALANCED
    SOVEREIGN_TURBO_MRAE = CTAI_SUITE_SOVEREIGN_TURBO_MRAE
    SOVEREIGN_TURBO_SW_MRAE = CTAI_SUITE_SOVEREIGN_TURBO_SW_MRAE
    SOVEREIGN_STREAM_AEGIS = CTAI_SUITE_SOVEREIGN_STREAM_AEGIS
    INTEROP_XWING = CTAI_SUITE_INTEROP_XWING
    CNSA2_STRICT = CTAI_SUITE_CNSA2_STRICT


class PolicyPreset(IntEnum):
    """Symmetric minimum security policy presets enforced on seal and open."""

    SOVEREIGN_MAX = CTAI_POLICY_SOVEREIGN_MAX
    SOVEREIGN_MAX_NON_LATTICE = CTAI_POLICY_SOVEREIGN_MAX_NON_LATTICE
    INTEROP_XWING = CTAI_POLICY_INTEROP_XWING
    CNSA2_STRICT_OPT_IN = CTAI_POLICY_CNSA2_STRICT_OPT_IN
    SOVEREIGN_BALANCED_NON_MRAE = CTAI_POLICY_SOVEREIGN_BALANCED_NON_MRAE
    SOVEREIGN_STREAM_HFT = CTAI_POLICY_SOVEREIGN_STREAM_HFT


class RecipientMode(IntEnum):
    """Recipient slot identification mode for ``0x02 MultiRecip`` envelopes."""

    ROUTING_HINT = CTAI_RECIPIENT_ROUTING_HINT
    ANONYMOUS = CTAI_RECIPIENT_ANONYMOUS


class EnvelopeType(IntEnum):
    """Wire envelope type identifiers (``0x01..0x04``)."""

    SINGLE_RECIP = CTAI_ENV_SINGLE_RECIP
    MULTI_RECIP = CTAI_ENV_MULTI_RECIP
    SIGNED = CTAI_ENV_SIGNED
    STREAM_CHUNK = CTAI_ENV_STREAM_CHUNK
    SESSION_CHANNEL = CTAI_ENV_SESSION_CHANNEL
    MERKLE_BATCH_SIGNED = CTAI_ENV_MERKLE_BATCH_SIGNED


class StatusCode(IntEnum):
    """Frozen C ABI status codes (1-to-1 with ``bindings/c/ctai.h``)."""

    OK = CTAI_OK
    AUTHENTICATION_FAILED = CTAI_ERR_AUTHENTICATION_FAILED
    POLICY_VIOLATION = CTAI_ERR_POLICY_VIOLATION
    KEY_EPOCH_EXPIRED = CTAI_ERR_KEY_EPOCH_EXPIRED
    MALFORMED_HEADER = CTAI_ERR_MALFORMED_HEADER
    INVALID_KEY_LENGTH = CTAI_ERR_INVALID_KEY_LENGTH
    STREAM_STATE_VIOLATION = CTAI_ERR_STREAM_STATE_VIOLATION
    ENTROPY_FAILURE = CTAI_ERR_ENTROPY_FAILURE
    FAULT_DETECTED = CTAI_ERR_FAULT_DETECTED
    NULL_POINTER = CTAI_ERR_NULL_POINTER
    INVALID_ARGUMENT = CTAI_ERR_INVALID_ARGUMENT
    INTERNAL_PANIC = CTAI_ERR_INTERNAL_PANIC
    BUFFER_TOO_SMALL = CTAI_ERR_BUFFER_TOO_SMALL


# ---------------------------------------------------------------------------
# Typed Exception Hierarchy
# ---------------------------------------------------------------------------


class CtaiError(Exception):
    """Base exception raised when a ``ctai-ffi`` call returns a non-zero status."""

    def __init__(self, status_code: int, message: str) -> None:
        self.status_code: int = int(status_code)
        self.message: str = message
        super().__init__(f"{message} (status={self.status_code})")


class AuthenticationFailedError(CtaiError):
    """Cryptographic authentication, decryption, or signature verification failed."""


class PolicyViolationError(CtaiError):
    """Caller policy rejected the suite, recipient mode, or signature state."""


class KeyEpochExpiredError(CtaiError):
    """Key epoch is older than ``min_key_epoch`` or mismatches the envelope epoch."""


class MalformedHeaderError(CtaiError):
    """Malformed wire header, unsupported version, invalid TLV, or trailing bytes."""


class InvalidKeyLengthError(CtaiError):
    """Invalid key or private seed byte length."""


class StreamStateViolationError(CtaiError):
    """Streaming sequence, post-final, closed-handle, truncation, or limit error."""


class EntropyFailureError(CtaiError):
    """OS entropy or DRBG failure."""


class FaultDetectedError(CtaiError):
    """Computational fault detected during verify-after-sign or dual execution."""


class NullPointerError(CtaiError):
    """Required pointer argument was NULL at the C ABI boundary."""


class InvalidArgumentError(CtaiError):
    """Invalid scalar or enum argument passed across the ABI boundary."""


class InternalPanicError(CtaiError):
    """Unexpected Rust panic caught safely at the FFI boundary."""


class BufferTooSmallError(CtaiError):
    """Caller-provided output buffer is smaller than the required byte length."""

    def __init__(
        self,
        status_code: int,
        message: str,
        required_len: Optional[int] = None,
    ) -> None:
        self.required_len: Optional[int] = required_len
        super().__init__(status_code, message)


_ERROR_MAP: Dict[int, Type[CtaiError]] = {
    CTAI_ERR_AUTHENTICATION_FAILED: AuthenticationFailedError,
    CTAI_ERR_POLICY_VIOLATION: PolicyViolationError,
    CTAI_ERR_KEY_EPOCH_EXPIRED: KeyEpochExpiredError,
    CTAI_ERR_MALFORMED_HEADER: MalformedHeaderError,
    CTAI_ERR_INVALID_KEY_LENGTH: InvalidKeyLengthError,
    CTAI_ERR_STREAM_STATE_VIOLATION: StreamStateViolationError,
    CTAI_ERR_ENTROPY_FAILURE: EntropyFailureError,
    CTAI_ERR_FAULT_DETECTED: FaultDetectedError,
    CTAI_ERR_NULL_POINTER: NullPointerError,
    CTAI_ERR_INVALID_ARGUMENT: InvalidArgumentError,
    CTAI_ERR_INTERNAL_PANIC: InternalPanicError,
    CTAI_ERR_BUFFER_TOO_SMALL: BufferTooSmallError,
}


def _error_from_status(lib: ctypes.CDLL, status: int, detail: Optional[str] = None) -> CtaiError:
    msg = detail if detail is not None else status_message_from_lib(lib, status)
    exc_cls = _ERROR_MAP.get(status, CtaiError)
    return exc_cls(status, msg)


def _check_status(lib: ctypes.CDLL, status: int) -> None:
    if status != CTAI_OK:
        raise _error_from_status(lib, status)


# ---------------------------------------------------------------------------
# Policy, HeaderInfo, and Zeroizable Keypair Containers
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Policy:
    """Symmetric minimum security policy enforced on both seal and open."""

    preset: Union[PolicyPreset, int] = PolicyPreset.SOVEREIGN_MAX
    min_key_epoch: int = 1
    require_sender_signature: bool = False

    @classmethod
    def sovereign_max(
        cls,
        min_key_epoch: int = 1,
        require_sender_signature: bool = False,
    ) -> Policy:
        """Default sovereign policy: accepts ``0x0102`` and ``0x0101``."""
        return cls(
            preset=PolicyPreset.SOVEREIGN_MAX,
            min_key_epoch=min_key_epoch,
            require_sender_signature=require_sender_signature,
        )

    @classmethod
    def sovereign_max_non_lattice(
        cls,
        min_key_epoch: int = 1,
        require_sender_signature: bool = False,
    ) -> Policy:
        """Strict non-lattice PQ policy: accepts ``0x0101`` only."""
        return cls(
            preset=PolicyPreset.SOVEREIGN_MAX_NON_LATTICE,
            min_key_epoch=min_key_epoch,
            require_sender_signature=require_sender_signature,
        )

    @classmethod
    def interop_xwing(
        cls,
        min_key_epoch: int = 1,
        require_sender_signature: bool = False,
    ) -> Policy:
        """Explicit IETF interop policy: accepts ``0x0201`` and stronger MRAE suites."""
        return cls(
            preset=PolicyPreset.INTEROP_XWING,
            min_key_epoch=min_key_epoch,
            require_sender_signature=require_sender_signature,
        )

    @classmethod
    def cnsa2_strict_opt_in(
        cls,
        min_key_epoch: int = 1,
        require_sender_signature: bool = False,
    ) -> Policy:
        """Explicit NSA CNSA 2.0 opt-in policy: permits ``0x0301``."""
        return cls(
            preset=PolicyPreset.CNSA2_STRICT_OPT_IN,
            min_key_epoch=min_key_epoch,
            require_sender_signature=require_sender_signature,
        )

    @classmethod
    def sovereign_balanced_non_mrae(
        cls,
        min_key_epoch: int = 1,
        require_sender_signature: bool = False,
    ) -> Policy:
        """Explicit non-MRAE opt-in policy: permits ``0x0103``."""
        return cls(
            preset=PolicyPreset.SOVEREIGN_BALANCED_NON_MRAE,
            min_key_epoch=min_key_epoch,
            require_sender_signature=require_sender_signature,
        )

    @classmethod
    def sovereign_stream_hft(
        cls,
        min_key_epoch: int = 1,
        require_sender_signature: bool = False,
    ) -> Policy:
        """Explicit non-MRAE HFT streaming policy: permits ``0x0114`` plus sovereign MRAE suites."""
        return cls(
            preset=PolicyPreset.SOVEREIGN_STREAM_HFT,
            min_key_epoch=min_key_epoch,
            require_sender_signature=require_sender_signature,
        )


@dataclass(frozen=True)
class HeaderInfo:
    """Cleartext header metadata returned by :func:`inspect_header`."""

    suite_id: Union[Suite, int]
    envelope_type: Union[EnvelopeType, int]
    flags: int
    key_epoch: int


class _BaseKeypair:
    """Base lifecycle container for 64-byte mutable ``sk_seed`` zeroization."""

    def __init__(self, suite_id: int, key_epoch: int, sk_seed: bytearray) -> None:
        self.suite_id: Union[Suite, int] = _coerce_suite(suite_id)
        self.key_epoch: int = key_epoch
        self._sk_seed: bytearray = sk_seed
        self._zeroized: bool = False
        self._lock: threading.Lock = threading.Lock()

    @property
    def sk_seed(self) -> bytearray:
        """Return the mutable 64-byte private seed, or raise ``RuntimeError`` if zeroized."""
        with self._lock:
            if self._zeroized:
                raise RuntimeError("keypair seed has been zeroized")
            return self._sk_seed

    @property
    def zeroized(self) -> bool:
        """Return ``True`` once :meth:`zeroize` or :meth:`close` has wiped ``sk_seed``."""
        with self._lock:
            return self._zeroized

    def zeroize(self) -> None:
        """Overwrite every byte of ``sk_seed`` with ``0`` in place."""
        lock = getattr(self, "_lock", None)
        if lock is None:
            seed = getattr(self, "_sk_seed", None)
            if seed is not None and len(seed) > 0:
                seed[:] = bytes(len(seed))
            self._zeroized = True
            return
        with lock:
            seed = getattr(self, "_sk_seed", None)
            if seed is not None and len(seed) > 0:
                seed[:] = bytes(len(seed))
            self._zeroized = True

    def close(self) -> None:
        """Alias for :meth:`zeroize`."""
        self.zeroize()

    def __enter__(self) -> Any:
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        self.zeroize()

    def __del__(self) -> None:
        try:
            self.zeroize()
        except Exception:
            pass


class KemKeypair(_BaseKeypair):
    """KEM keypair holding a zeroizable 64-byte ``sk_seed`` and wire ``ek``."""

    def __init__(self, suite_id: int, key_epoch: int, sk_seed: bytearray, ek: bytes) -> None:
        super().__init__(suite_id, key_epoch, sk_seed)
        self.ek: bytes = ek

    def __repr__(self) -> str:
        return (
            f"KemKeypair(suite_id={self.suite_id!r}, key_epoch={self.key_epoch}, "
            f"ek_len={len(self.ek)}, zeroized={self._zeroized})"
        )


class SigKeypair(_BaseKeypair):
    """Signing keypair holding a zeroizable 64-byte ``sk_seed`` and wire ``vk``."""

    def __init__(self, suite_id: int, key_epoch: int, sk_seed: bytearray, vk: bytes) -> None:
        super().__init__(suite_id, key_epoch, sk_seed)
        self.vk: bytes = vk

    def __repr__(self) -> str:
        return (
            f"SigKeypair(suite_id={self.suite_id!r}, key_epoch={self.key_epoch}, "
            f"vk_len={len(self.vk)}, zeroized={self._zeroized})"
        )


class _BaseNativeKey:
    """Thread-safe lifecycle container for immutable native cached key handles.

    Uses a lightweight in-flight reference counter so concurrent threads can run
    decapsulation/signing calls in parallel across the GIL while ``close()``
    defers native deallocation until all in-flight calls complete.
    """

    def __init__(
        self,
        suite_id: int,
        key_epoch: int,
        lib: ctypes.CDLL,
        free_fn: Callable[[Any], None],
    ) -> None:
        self.suite_id: Union[Suite, int] = _coerce_suite(suite_id)
        self.key_epoch: int = key_epoch
        self._lib: ctypes.CDLL = lib
        self._free_fn: Callable[[Any], None] = free_fn
        self._handle: Optional[Any] = None
        self._lock: threading.Lock = threading.Lock()
        self._in_use: int = 0
        self._closing: bool = False

    @property
    def closed(self) -> bool:
        """Return ``True`` once :meth:`close` has been requested or completed."""
        lock = getattr(self, "_lock", None)
        if lock is None:
            return True
        with lock:
            return self._closing or not self._handle

    def _acquire_handle(self) -> Any:
        with self._lock:
            if self._closing or not self._handle:
                raise RuntimeError(f"{type(self).__name__} is closed")
            self._in_use += 1
            return self._handle

    def _release_handle(self) -> None:
        handle_to_free: Optional[Any] = None
        with self._lock:
            self._in_use -= 1
            if self._closing and self._in_use == 0 and self._handle:
                handle_to_free = self._handle
                self._handle = None
        if handle_to_free:
            self._free_fn(handle_to_free)

    def close(self) -> None:
        """Zeroize and release the native key handle (idempotent, thread-safe)."""
        handle_to_free: Optional[Any] = None
        lock = getattr(self, "_lock", None)
        if lock is None:
            return
        with lock:
            self._closing = True
            if self._in_use == 0 and self._handle:
                handle_to_free = self._handle
                self._handle = None
        if handle_to_free:
            free_fn = getattr(self, "_free_fn", None)
            if free_fn is not None:
                free_fn(handle_to_free)

    def __enter__(self) -> Any:
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        self.close()

    def __del__(self) -> None:
        try:
            self.close()
        except Exception:
            pass


class ExpandedKemKey(_BaseNativeKey):
    """Pre-expanded, immutable, thread-safe KEM decapsulation key handle."""

    def __init__(
        self,
        suite: int,
        sk_seed: BufferLike,
        epoch: int = 1,
        *,
        cache_matrix_a: bool = False,
    ) -> None:
        lib = get_lib()
        suite_u16 = _validate_uint(suite, bits=16, name="suite")
        epoch_u32 = _validate_uint(epoch, bits=32, name="epoch")
        super().__init__(suite_u16, epoch_u32, lib, lib.ctai_kem_key_free)
        self.cache_matrix_a: bool = bool(cache_matrix_a)

        with CArgScope() as scope:
            sk_ptr = _validate_seed(sk_seed, name="sk_seed", scope=scope)
            out_handle = ctypes.POINTER(CtaiExpandedKemKeyHandle)()
            c_fn = (
                lib.ctai_kem_key_expand_cached_matrix_a
                if self.cache_matrix_a
                else lib.ctai_kem_key_expand
            )
            status = c_fn(suite_u16, sk_ptr, epoch_u32, ctypes.byref(out_handle))
            _check_status(lib, status)
            self._handle = out_handle

    @classmethod
    def from_keypair(
        cls,
        kp: KemKeypair,
        *,
        cache_matrix_a: bool = False,
    ) -> ExpandedKemKey:
        """Expand a :class:`KemKeypair` into a reusable :class:`ExpandedKemKey`."""
        if not isinstance(kp, KemKeypair):
            raise TypeError(f"kp must be a KemKeypair, got {type(kp).__name__}")
        return cls(kp.suite_id, kp.sk_seed, kp.key_epoch, cache_matrix_a=cache_matrix_a)

    def __enter__(self) -> ExpandedKemKey:
        return self

    def __repr__(self) -> str:
        return (
            f"ExpandedKemKey(suite_id={self.suite_id!r}, key_epoch={self.key_epoch}, "
            f"cache_matrix_a={self.cache_matrix_a}, closed={self.closed})"
        )


class PreparedSigKey(_BaseNativeKey):
    """Pre-prepared, immutable, thread-safe signing key handle."""

    def __init__(
        self,
        suite: int,
        sk_seed: BufferLike,
        epoch: int = 1,
    ) -> None:
        lib = get_lib()
        suite_u16 = _validate_uint(suite, bits=16, name="suite")
        epoch_u32 = _validate_uint(epoch, bits=32, name="epoch")
        super().__init__(suite_u16, epoch_u32, lib, lib.ctai_sig_key_free)

        with CArgScope() as scope:
            sk_ptr = _validate_seed(sk_seed, name="sk_seed", scope=scope)
            out_handle = ctypes.POINTER(CtaiPreparedSigKeyHandle)()
            status = lib.ctai_sig_key_prepare(
                suite_u16,
                sk_ptr,
                epoch_u32,
                ctypes.byref(out_handle),
            )
            _check_status(lib, status)
            self._handle = out_handle

    @classmethod
    def from_keypair(cls, kp: SigKeypair) -> PreparedSigKey:
        """Prepare a :class:`SigKeypair` into a reusable :class:`PreparedSigKey`."""
        if not isinstance(kp, SigKeypair):
            raise TypeError(f"kp must be a SigKeypair, got {type(kp).__name__}")
        return cls(kp.suite_id, kp.sk_seed, kp.key_epoch)

    def __enter__(self) -> PreparedSigKey:
        return self

    def __repr__(self) -> str:
        return (
            f"PreparedSigKey(suite_id={self.suite_id!r}, key_epoch={self.key_epoch}, "
            f"closed={self.closed})"
        )


# ---------------------------------------------------------------------------
# Internal Validation & ABI Conversion Helpers
# ---------------------------------------------------------------------------


def _coerce_suite(value: int) -> Union[Suite, int]:
    try:
        return Suite(value)
    except ValueError:
        return int(value)


def _coerce_envelope_type(value: int) -> Union[EnvelopeType, int]:
    try:
        return EnvelopeType(value)
    except ValueError:
        return int(value)


def _coerce_status(value: int) -> Union[StatusCode, int]:
    try:
        return StatusCode(value)
    except ValueError:
        return int(value)


def _validate_uint(value: int, *, bits: int, name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise TypeError(f"{name} must be an int, got {type(value).__name__}")
    max_val = (1 << bits) - 1
    if value < 0 or value > max_val:
        raise InvalidArgumentError(
            CTAI_ERR_INVALID_ARGUMENT,
            f"{name} must fit in unsigned {bits}-bit range [0, {max_val}], got {value}",
        )
    return int(value)


def _to_c_policy(policy: Optional[Policy]) -> CtaiPolicy:
    resolved = Policy.sovereign_max() if policy is None else policy
    if not isinstance(resolved, Policy):
        raise TypeError(f"policy must be a Policy instance or None, got {type(resolved).__name__}")
    preset_u32 = _validate_uint(resolved.preset, bits=32, name="policy.preset")
    epoch_u32 = _validate_uint(resolved.min_key_epoch, bits=32, name="policy.min_key_epoch")
    return CtaiPolicy(
        preset=preset_u32,
        min_key_epoch=epoch_u32,
        require_sender_signature=1 if resolved.require_sender_signature else 0,
        _reserved=(ctypes.c_uint8 * 3)(0, 0, 0),
    )


def _validate_seed(seed: BufferLike, *, name: str, scope: CArgScope) -> Any:
    ptr, length, keepalive = to_c_bytes(seed, name=name)
    scope.track(keepalive)
    if length != CTAI_SEED_BYTES:
        raise InvalidKeyLengthError(
            CTAI_ERR_INVALID_KEY_LENGTH,
            f"{name} must be exactly {CTAI_SEED_BYTES} bytes, got {length}",
        )
    return ptr


def _validate_opt_seed(seed: Optional[BufferLike], *, name: str, scope: CArgScope) -> Any:
    if seed is None:
        return None
    return _validate_seed(seed, name=name, scope=scope)


def _keygen_common(
    c_fn_name: str,
    suite: int,
    key_epoch: int,
) -> tuple[int, int, bytearray, bytes]:
    lib = get_lib()
    suite_u16 = _validate_uint(suite, bits=16, name="suite")
    epoch_u32 = _validate_uint(key_epoch, bits=32, name="key_epoch")

    sk_seed = bytearray(CTAI_SEED_BYTES)
    sk_arr = (ctypes.c_uint8 * CTAI_SEED_BYTES).from_buffer(sk_seed)
    out_buf = CtaiBuffer()
    c_fn = getattr(lib, c_fn_name)
    try:
        # Pass the ctypes array directly to the POINTER(c_uint8) parameter to avoid
        # ctypes.cast self-cycles that would keep sk_seed's PEP 3118 export lock alive.
        status = c_fn(
            suite_u16,
            epoch_u32,
            sk_arr,
            ctypes.byref(out_buf),
        )
        if status != CTAI_OK:
            sk_seed[:] = bytes(CTAI_SEED_BYTES)
            raise _error_from_status(lib, status)
        pub_bytes = buffer_to_bytes(out_buf)
    finally:
        del sk_arr
        lib.ctai_buffer_free(ctypes.byref(out_buf))
    return suite_u16, epoch_u32, sk_seed, pub_bytes


def _open_common(
    c_fn_name: str,
    recipient_sk_seed: BufferLike,
    envelope: BufferLike,
    aad: Optional[BufferLike],
    recipient_epoch: int,
    suite: int,
    policy: Optional[Policy],
    expected_sender_vk: Optional[BufferLike],
) -> bytes:
    lib = get_lib()
    suite_u16 = _validate_uint(suite, bits=16, name="suite")
    epoch_u32 = _validate_uint(recipient_epoch, bits=32, name="recipient_epoch")
    c_policy = _to_c_policy(policy)

    with CArgScope() as scope:
        sk_ptr = _validate_seed(recipient_sk_seed, name="recipient_sk_seed", scope=scope)
        vk_ptr, vk_len, vk_keepalive = to_c_bytes(
            expected_sender_vk,
            name="expected_sender_vk",
            allow_none=True,
            empty_as_non_null=True,
        )
        scope.track(vk_keepalive)
        env_ptr, env_len, env_keepalive = to_c_bytes(envelope, name="envelope")
        scope.track(env_keepalive)
        aad_ptr, aad_len, aad_keepalive = to_c_bytes(aad, name="aad", allow_none=True)
        scope.track(aad_keepalive)

        out_buf = CtaiBuffer()
        c_fn = getattr(lib, c_fn_name)
        try:
            status = c_fn(
                suite_u16,
                ctypes.byref(c_policy),
                sk_ptr,
                epoch_u32,
                vk_ptr,
                vk_len,
                env_ptr,
                env_len,
                aad_ptr,
                aad_len,
                ctypes.byref(out_buf),
            )
            _check_status(lib, status)
            return buffer_to_bytes(out_buf)
        finally:
            lib.ctai_buffer_free(ctypes.byref(out_buf))


# ---------------------------------------------------------------------------
# Metadata & Key Generation API
# ---------------------------------------------------------------------------


def version() -> str:
    """Return the native ``ctai-ffi`` library version string."""
    lib = get_lib()
    raw = lib.ctai_version()
    return raw.decode("utf-8", errors="replace") if raw else ""


def status_message(status_code: int) -> str:
    """Return the human-readable description for a C ABI status code."""
    if isinstance(status_code, bool) or not isinstance(status_code, int):
        raise TypeError(f"status_code must be an int, got {type(status_code).__name__}")
    if not (-(1 << 31) <= status_code < (1 << 31)):
        raise InvalidArgumentError(
            CTAI_ERR_INVALID_ARGUMENT,
            f"status_code must fit in signed 32-bit range [-(1<<31), (1<<31)-1], got {status_code}",
        )
    lib = get_lib()
    return status_message_from_lib(lib, status_code)


def kem_keygen(suite: int = Suite.DEFAULT, key_epoch: int = 1) -> KemKeypair:
    """Generate a fresh 64-byte KEM seed and derive its wire ``EncapsulationKey``."""
    suite_u16, epoch_u32, sk_seed, ek_bytes = _keygen_common(
        "ctai_kem_keygen",
        suite,
        key_epoch,
    )
    return KemKeypair(suite_id=suite_u16, key_epoch=epoch_u32, sk_seed=sk_seed, ek=ek_bytes)


def sig_keygen(suite: int = Suite.DEFAULT, key_epoch: int = 1) -> SigKeypair:
    """Generate a fresh 64-byte signing seed and derive its wire ``VerifyingKey``."""
    suite_u16, epoch_u32, sk_seed, vk_bytes = _keygen_common(
        "ctai_sig_keygen",
        suite,
        key_epoch,
    )
    return SigKeypair(suite_id=suite_u16, key_epoch=epoch_u32, sk_seed=sk_seed, vk=vk_bytes)


def expand_kem_key(
    suite: int,
    sk_seed: BufferLike,
    epoch: int = 1,
    *,
    cache_matrix_a: bool = False,
) -> ExpandedKemKey:
    """Expand a 64-byte KEM private seed once into a reusable :class:`ExpandedKemKey`."""
    return ExpandedKemKey(suite, sk_seed, epoch, cache_matrix_a=cache_matrix_a)


def prepare_sig_key(
    suite: int,
    sk_seed: BufferLike,
    epoch: int = 1,
) -> PreparedSigKey:
    """Prepare a 64-byte signing private seed once into a reusable :class:`PreparedSigKey`."""
    return PreparedSigKey(suite, sk_seed, epoch)


# ---------------------------------------------------------------------------
# 0x01 Single-Recipient & 0x02 Multi-Recipient Envelopes
# ---------------------------------------------------------------------------


def seal(
    recipient_ek: BufferLike,
    plaintext: BufferLike,
    aad: Optional[BufferLike] = b"",
    suite: int = Suite.DEFAULT,
    policy: Optional[Policy] = None,
    sender_sk_seed: Optional[BufferLike] = None,
    sender_epoch: int = 1,
) -> bytes:
    """Seal a ``0x01 SingleRecip`` envelope with optional inner ``StE`` signature."""
    lib = get_lib()
    suite_u16 = _validate_uint(suite, bits=16, name="suite")
    epoch_u32 = _validate_uint(sender_epoch, bits=32, name="sender_epoch")
    c_policy = _to_c_policy(policy)

    with CArgScope() as scope:
        ek_ptr, ek_len, ek_keepalive = to_c_bytes(
            recipient_ek,
            name="recipient_ek",
            empty_as_non_null=True,
        )
        scope.track(ek_keepalive)
        sk_ptr = _validate_opt_seed(sender_sk_seed, name="sender_sk_seed", scope=scope)
        pt_ptr, pt_len, pt_keepalive = to_c_bytes(plaintext, name="plaintext")
        scope.track(pt_keepalive)
        aad_ptr, aad_len, aad_keepalive = to_c_bytes(aad, name="aad", allow_none=True)
        scope.track(aad_keepalive)

        out_buf = CtaiBuffer()
        try:
            status = lib.ctai_seal(
                suite_u16,
                ctypes.byref(c_policy),
                ek_ptr,
                ek_len,
                sk_ptr,
                epoch_u32,
                pt_ptr,
                pt_len,
                aad_ptr,
                aad_len,
                ctypes.byref(out_buf),
            )
            _check_status(lib, status)
            return buffer_to_bytes(out_buf)
        finally:
            lib.ctai_buffer_free(ctypes.byref(out_buf))


def open_envelope(
    recipient_sk_seed: BufferLike,
    envelope: BufferLike,
    aad: Optional[BufferLike] = b"",
    recipient_epoch: int = 1,
    suite: int = Suite.DEFAULT,
    policy: Optional[Policy] = None,
    expected_sender_vk: Optional[BufferLike] = None,
) -> bytes:
    """Open and authenticate a ``0x01 SingleRecip`` envelope."""
    return _open_common(
        "ctai_open",
        recipient_sk_seed=recipient_sk_seed,
        envelope=envelope,
        aad=aad,
        recipient_epoch=recipient_epoch,
        suite=suite,
        policy=policy,
        expected_sender_vk=expected_sender_vk,
    )


def multi_seal(
    recipient_eks: Iterable[BufferLike],
    plaintext: BufferLike,
    aad: Optional[BufferLike] = b"",
    recipient_mode: int = RecipientMode.ROUTING_HINT,
    suite: int = Suite.DEFAULT,
    policy: Optional[Policy] = None,
    sender_sk_seed: Optional[BufferLike] = None,
    sender_epoch: int = 1,
) -> bytes:
    """Seal a ``0x02 MultiRecip`` broadcast envelope (``RoutingHint`` or ``Anonymous``)."""
    lib = get_lib()
    suite_u16 = _validate_uint(suite, bits=16, name="suite")
    mode_u32 = _validate_uint(recipient_mode, bits=32, name="recipient_mode")
    epoch_u32 = _validate_uint(sender_epoch, bits=32, name="sender_epoch")
    c_policy = _to_c_policy(policy)

    ek_inputs: list[BufferLike] = []
    for ek in recipient_eks:
        if len(ek_inputs) >= _MAX_RECIPIENTS:
            raise MalformedHeaderError(
                CTAI_ERR_MALFORMED_HEADER,
                f"recipient_eks count exceeds maximum ({_MAX_RECIPIENTS})",
            )
        ek_inputs.append(ek)

    recip_count = len(ek_inputs)
    with CArgScope() as scope:
        if recip_count > 0:
            slices_array: Any = (CtaiByteSlice * recip_count)()
            for idx, ek in enumerate(ek_inputs):
                ek_ptr, ek_len, owner = to_c_bytes(
                    ek,
                    name=f"recipient_eks[{idx}]",
                    empty_as_non_null=True,
                )
                scope.track(owner)
                slices_array[idx].ptr = ek_ptr
                slices_array[idx].len = ek_len
        else:
            slices_array = EMPTY_SLICE_SENTINEL_PTR

        sk_ptr = _validate_opt_seed(sender_sk_seed, name="sender_sk_seed", scope=scope)
        pt_ptr, pt_len, pt_keepalive = to_c_bytes(plaintext, name="plaintext")
        scope.track(pt_keepalive)
        aad_ptr, aad_len, aad_keepalive = to_c_bytes(aad, name="aad", allow_none=True)
        scope.track(aad_keepalive)

        out_buf = CtaiBuffer()
        try:
            status = lib.ctai_multi_seal(
                suite_u16,
                ctypes.byref(c_policy),
                slices_array,
                recip_count,
                mode_u32,
                sk_ptr,
                epoch_u32,
                pt_ptr,
                pt_len,
                aad_ptr,
                aad_len,
                ctypes.byref(out_buf),
            )
            _check_status(lib, status)
            return buffer_to_bytes(out_buf)
        finally:
            lib.ctai_buffer_free(ctypes.byref(out_buf))


def multi_open(
    recipient_sk_seed: BufferLike,
    envelope: BufferLike,
    aad: Optional[BufferLike] = b"",
    recipient_epoch: int = 1,
    suite: int = Suite.DEFAULT,
    policy: Optional[Policy] = None,
    expected_sender_vk: Optional[BufferLike] = None,
) -> bytes:
    """Open and authenticate a ``0x02 MultiRecip`` broadcast envelope."""
    return _open_common(
        "ctai_multi_open",
        recipient_sk_seed=recipient_sk_seed,
        envelope=envelope,
        aad=aad,
        recipient_epoch=recipient_epoch,
        suite=suite,
        policy=policy,
        expected_sender_vk=expected_sender_vk,
    )


# ---------------------------------------------------------------------------
# 0x03 Standalone Signed Envelopes (Attached & Detached)
# ---------------------------------------------------------------------------


def sign(
    sender_sk_seed: BufferLike,
    message: BufferLike,
    aad: Optional[BufferLike] = b"",
    detached: bool = False,
    sender_epoch: int = 1,
    suite: int = Suite.DEFAULT,
    policy: Optional[Policy] = None,
) -> bytes:
    """Create a ``0x03 Signed`` attached (``detached=False``) or detached signature."""
    lib = get_lib()
    suite_u16 = _validate_uint(suite, bits=16, name="suite")
    epoch_u32 = _validate_uint(sender_epoch, bits=32, name="sender_epoch")
    c_policy = _to_c_policy(policy)

    with CArgScope() as scope:
        sk_ptr = _validate_seed(sender_sk_seed, name="sender_sk_seed", scope=scope)
        msg_ptr, msg_len, msg_keepalive = to_c_bytes(message, name="message")
        scope.track(msg_keepalive)
        aad_ptr, aad_len, aad_keepalive = to_c_bytes(aad, name="aad", allow_none=True)
        scope.track(aad_keepalive)

        out_buf = CtaiBuffer()
        try:
            status = lib.ctai_sign(
                suite_u16,
                ctypes.byref(c_policy),
                sk_ptr,
                epoch_u32,
                msg_ptr,
                msg_len,
                aad_ptr,
                aad_len,
                1 if detached else 0,
                ctypes.byref(out_buf),
            )
            _check_status(lib, status)
            return buffer_to_bytes(out_buf)
        finally:
            lib.ctai_buffer_free(ctypes.byref(out_buf))


def verify(
    sender_vk: BufferLike,
    envelope: BufferLike,
    detached_msg: Optional[BufferLike] = None,
    aad: Optional[BufferLike] = b"",
    suite: int = Suite.DEFAULT,
    policy: Optional[Policy] = None,
) -> bytes:
    """Verify an attached or detached ``0x03 Signed`` envelope.

    Returns the recovered payload bytes for attached signatures, or ``b""`` for
    detached signatures.
    """
    lib = get_lib()
    suite_u16 = _validate_uint(suite, bits=16, name="suite")
    c_policy = _to_c_policy(policy)

    with CArgScope() as scope:
        vk_ptr, vk_len, vk_keepalive = to_c_bytes(
            sender_vk,
            name="sender_vk",
            empty_as_non_null=True,
        )
        scope.track(vk_keepalive)
        env_ptr, env_len, env_keepalive = to_c_bytes(envelope, name="envelope")
        scope.track(env_keepalive)
        det_ptr, det_len, det_keepalive = to_c_bytes(
            detached_msg,
            name="detached_msg",
            allow_none=True,
            empty_as_non_null=True,
        )
        scope.track(det_keepalive)
        aad_ptr, aad_len, aad_keepalive = to_c_bytes(aad, name="aad", allow_none=True)
        scope.track(aad_keepalive)

        out_buf = CtaiBuffer()
        try:
            status = lib.ctai_verify(
                suite_u16,
                ctypes.byref(c_policy),
                vk_ptr,
                vk_len,
                env_ptr,
                env_len,
                det_ptr,
                det_len,
                aad_ptr,
                aad_len,
                ctypes.byref(out_buf),
            )
            _check_status(lib, status)
            return buffer_to_bytes(out_buf)
        finally:
            lib.ctai_buffer_free(ctypes.byref(out_buf))


# ---------------------------------------------------------------------------
# 0x04 Stateful Streaming AEAD
# ---------------------------------------------------------------------------


class StreamSealer:
    """Stateful ``0x04 StreamChunk`` sealer with deterministic resource cleanup."""

    def __init__(
        self,
        recipient_ek: BufferLike,
        aad: Optional[BufferLike] = b"",
        suite: int = Suite.DEFAULT,
        policy: Optional[Policy] = None,
    ) -> None:
        self._handle: Optional[Any] = None
        self._lock: threading.Lock = threading.Lock()
        lib = get_lib()
        self._lib: ctypes.CDLL = lib
        self._free_fn: Callable[[Any], None] = lib.ctai_stream_sealer_free

        suite_u16 = _validate_uint(suite, bits=16, name="suite")
        c_policy = _to_c_policy(policy)
        with CArgScope() as scope:
            ek_ptr, ek_len, ek_keepalive = to_c_bytes(
                recipient_ek,
                name="recipient_ek",
                empty_as_non_null=True,
            )
            scope.track(ek_keepalive)
            aad_ptr, aad_len, aad_keepalive = to_c_bytes(aad, name="aad", allow_none=True)
            scope.track(aad_keepalive)

            out_handle = ctypes.POINTER(CtaiStreamSealerHandle)()
            status = lib.ctai_stream_sealer_new(
                suite_u16,
                ctypes.byref(c_policy),
                ek_ptr,
                ek_len,
                aad_ptr,
                aad_len,
                ctypes.byref(out_handle),
            )
            _check_status(lib, status)
            self._handle = out_handle

    def seal_chunk(self, plaintext: BufferLike, is_final: bool = False) -> bytes:
        """Encrypt and authenticate the next sequential chunk (up to 16 MiB)."""
        with self._lock:
            if not self._handle:
                raise StreamStateViolationError(
                    CTAI_ERR_STREAM_STATE_VIOLATION,
                    "stream sealer is closed",
                )
            with CArgScope() as scope:
                pt_ptr, pt_len, pt_keepalive = to_c_bytes(plaintext, name="plaintext")
                scope.track(pt_keepalive)
                out_buf = CtaiBuffer()
                try:
                    status = self._lib.ctai_stream_sealer_seal_chunk(
                        self._handle,
                        pt_ptr,
                        pt_len,
                        1 if is_final else 0,
                        ctypes.byref(out_buf),
                    )
                    _check_status(self._lib, status)
                    return buffer_to_bytes(out_buf)
                finally:
                    self._lib.ctai_buffer_free(ctypes.byref(out_buf))

    def seal_chunk_into(
        self,
        plaintext: BufferLike,
        out_buf: WritableBufferLike,
        *,
        is_final: bool = False,
    ) -> int:
        """Encrypt and authenticate the next sequential chunk directly into ``out_buf``."""
        with self._lock:
            if not self._handle:
                raise StreamStateViolationError(
                    CTAI_ERR_STREAM_STATE_VIOLATION,
                    "stream sealer is closed",
                )
            with CArgScope() as scope:
                pt_ptr, pt_len, pt_keepalive = to_c_bytes(plaintext, name="plaintext")
                scope.track(pt_keepalive)
                out_len = ctypes.c_size_t(0)
                c_out, out_cap = to_writable_c_bytes(out_buf, name="out_buf")
                try:
                    status = self._lib.ctai_stream_sealer_seal_chunk_into(
                        self._handle,
                        pt_ptr,
                        pt_len,
                        1 if is_final else 0,
                        c_out,
                        out_cap,
                        ctypes.byref(out_len),
                    )
                    written = int(out_len.value)
                finally:
                    c_out = None
            if status == CTAI_ERR_BUFFER_TOO_SMALL:
                raise BufferTooSmallError(
                    CTAI_ERR_BUFFER_TOO_SMALL,
                    status_message_from_lib(self._lib, status),
                    required_len=written,
                )
            _check_status(self._lib, status)
            return written

    def close(self) -> None:
        """Zeroize and release the native ``CtaiStreamSealer`` handle (idempotent)."""
        with self._lock:
            handle = getattr(self, "_handle", None)
            free_fn = getattr(self, "_free_fn", None)
            if handle and free_fn is not None:
                self._handle = None
                free_fn(handle)

    def __enter__(self) -> StreamSealer:
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        self.close()

    def __del__(self) -> None:
        try:
            self.close()
        except Exception:
            pass


class StreamOpener:
    """Stateful ``0x04 StreamChunk`` opener with mandatory :meth:`finish` verification."""

    def __init__(
        self,
        recipient_sk_seed: BufferLike,
        aad: Optional[BufferLike] = b"",
        recipient_epoch: int = 1,
        suite: int = Suite.DEFAULT,
        policy: Optional[Policy] = None,
    ) -> None:
        self._handle: Optional[Any] = None
        self._lock: threading.Lock = threading.Lock()
        lib = get_lib()
        self._lib: ctypes.CDLL = lib
        self._free_fn: Callable[[Any], None] = lib.ctai_stream_opener_free

        suite_u16 = _validate_uint(suite, bits=16, name="suite")
        epoch_u32 = _validate_uint(recipient_epoch, bits=32, name="recipient_epoch")
        c_policy = _to_c_policy(policy)
        with CArgScope() as scope:
            sk_ptr = _validate_seed(recipient_sk_seed, name="recipient_sk_seed", scope=scope)
            aad_ptr, aad_len, aad_keepalive = to_c_bytes(aad, name="aad", allow_none=True)
            scope.track(aad_keepalive)

            out_handle = ctypes.POINTER(CtaiStreamOpenerHandle)()
            status = lib.ctai_stream_opener_new(
                suite_u16,
                ctypes.byref(c_policy),
                sk_ptr,
                epoch_u32,
                aad_ptr,
                aad_len,
                ctypes.byref(out_handle),
            )
            _check_status(lib, status)
            self._handle = out_handle

    @classmethod
    def from_expanded(
        cls,
        expanded_key: ExpandedKemKey,
        policy: Optional[Policy] = None,
        aad: Optional[BufferLike] = b"",
    ) -> StreamOpener:
        """Initialize a :class:`StreamOpener` backed by a cached :class:`ExpandedKemKey`.

        The native opener retains an internal reference-counted handle so ``expanded_key``
        may safely be closed before chunks are opened.
        """
        if not isinstance(expanded_key, ExpandedKemKey):
            raise TypeError(
                f"expanded_key must be an ExpandedKemKey, got {type(expanded_key).__name__}"
            )
        lib = get_lib()
        c_policy = _to_c_policy(policy)
        owned_handle: Optional[Any] = None
        try:
            key_handle = expanded_key._acquire_handle()
            try:
                with CArgScope() as scope:
                    aad_ptr, aad_len, aad_keepalive = to_c_bytes(aad, name="aad", allow_none=True)
                    scope.track(aad_keepalive)
                    out_handle = ctypes.POINTER(CtaiStreamOpenerHandle)()
                    status = lib.ctai_stream_opener_new_expanded(
                        key_handle,
                        ctypes.byref(c_policy),
                        aad_ptr,
                        aad_len,
                        ctypes.byref(out_handle),
                    )
                    _check_status(lib, status)
                    owned_handle = out_handle
            finally:
                expanded_key._release_handle()

            instance = cls.__new__(cls)
            instance._lock = threading.Lock()
            instance._lib = lib
            instance._free_fn = lib.ctai_stream_opener_free
            instance._handle = owned_handle
            owned_handle = None
            return instance
        except BaseException:
            if owned_handle:
                lib.ctai_stream_opener_free(owned_handle)
            raise

    def open_chunk(self, chunk: BufferLike) -> bytes:
        """Authenticate and decrypt the next sequential stream chunk."""
        with self._lock:
            if not self._handle:
                raise StreamStateViolationError(
                    CTAI_ERR_STREAM_STATE_VIOLATION,
                    "stream opener is closed",
                )
            with CArgScope() as scope:
                chunk_ptr, chunk_len, chunk_keepalive = to_c_bytes(chunk, name="chunk")
                scope.track(chunk_keepalive)
                out_buf = CtaiBuffer()
                try:
                    status = self._lib.ctai_stream_opener_open_chunk(
                        self._handle,
                        chunk_ptr,
                        chunk_len,
                        ctypes.byref(out_buf),
                    )
                    _check_status(self._lib, status)
                    return buffer_to_bytes(out_buf)
                finally:
                    self._lib.ctai_buffer_free(ctypes.byref(out_buf))

    def open_chunk_into(
        self,
        chunk: BufferLike,
        out_buf: WritableBufferLike,
    ) -> int:
        """Authenticate and decrypt the next sequential stream chunk directly into ``out_buf``."""
        with self._lock:
            if not self._handle:
                raise StreamStateViolationError(
                    CTAI_ERR_STREAM_STATE_VIOLATION,
                    "stream opener is closed",
                )
            with CArgScope() as scope:
                chunk_ptr, chunk_len, chunk_keepalive = to_c_bytes(chunk, name="chunk")
                scope.track(chunk_keepalive)
                out_len = ctypes.c_size_t(0)
                c_out, out_cap = to_writable_c_bytes(out_buf, name="out_buf")
                try:
                    status = self._lib.ctai_stream_opener_open_chunk_into(
                        self._handle,
                        chunk_ptr,
                        chunk_len,
                        c_out,
                        out_cap,
                        ctypes.byref(out_len),
                    )
                    written = int(out_len.value)
                finally:
                    c_out = None
            if status == CTAI_ERR_BUFFER_TOO_SMALL:
                raise BufferTooSmallError(
                    CTAI_ERR_BUFFER_TOO_SMALL,
                    status_message_from_lib(self._lib, status),
                    required_len=written,
                )
            _check_status(self._lib, status)
            return written

    def finish(self) -> None:
        """Verify that a terminal ``is_final=True`` chunk was authenticated."""
        with self._lock:
            if not self._handle:
                raise StreamStateViolationError(
                    CTAI_ERR_STREAM_STATE_VIOLATION,
                    "stream opener is closed",
                )
            status = self._lib.ctai_stream_opener_finish(self._handle)
            _check_status(self._lib, status)

    def close(self) -> None:
        """Zeroize and release the native ``CtaiStreamOpener`` handle (idempotent)."""
        with self._lock:
            handle = getattr(self, "_handle", None)
            free_fn = getattr(self, "_free_fn", None)
            if handle and free_fn is not None:
                self._handle = None
                free_fn(handle)

    def __enter__(self) -> StreamOpener:
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        self.close()

    def __del__(self) -> None:
        try:
            self.close()
        except Exception:
            pass


# ---------------------------------------------------------------------------
# Cached-Key High-Frequency & Multi-Core Batch Operations
# ---------------------------------------------------------------------------


def _open_expanded_common(
    c_fn_name: str,
    recipient_key: ExpandedKemKey,
    envelope: BufferLike,
    aad: Optional[BufferLike],
    policy: Optional[Policy],
    expected_sender_vk: Optional[BufferLike],
) -> bytes:
    if not isinstance(recipient_key, ExpandedKemKey):
        raise TypeError(
            f"recipient_key must be an ExpandedKemKey, got {type(recipient_key).__name__}"
        )
    lib = get_lib()
    c_policy = _to_c_policy(policy)
    key_handle = recipient_key._acquire_handle()
    try:
        with CArgScope() as scope:
            vk_ptr, vk_len, vk_keepalive = to_c_bytes(
                expected_sender_vk,
                name="expected_sender_vk",
                allow_none=True,
                empty_as_non_null=True,
            )
            scope.track(vk_keepalive)
            env_ptr, env_len, env_keepalive = to_c_bytes(envelope, name="envelope")
            scope.track(env_keepalive)
            aad_ptr, aad_len, aad_keepalive = to_c_bytes(aad, name="aad", allow_none=True)
            scope.track(aad_keepalive)

            out_buf = CtaiBuffer()
            c_fn = getattr(lib, c_fn_name)
            try:
                status = c_fn(
                    key_handle,
                    ctypes.byref(c_policy),
                    vk_ptr,
                    vk_len,
                    env_ptr,
                    env_len,
                    aad_ptr,
                    aad_len,
                    ctypes.byref(out_buf),
                )
                _check_status(lib, status)
                return buffer_to_bytes(out_buf)
            finally:
                lib.ctai_buffer_free(ctypes.byref(out_buf))
    finally:
        recipient_key._release_handle()


def open_expanded(
    recipient_key: ExpandedKemKey,
    envelope: BufferLike,
    aad: Optional[BufferLike] = b"",
    policy: Optional[Policy] = None,
    expected_sender_vk: Optional[BufferLike] = None,
) -> bytes:
    """Open and authenticate a ``0x01 SingleRecip`` envelope using a cached :class:`ExpandedKemKey`."""
    return _open_expanded_common(
        "ctai_open_expanded",
        recipient_key=recipient_key,
        envelope=envelope,
        aad=aad,
        policy=policy,
        expected_sender_vk=expected_sender_vk,
    )


def multi_open_expanded(
    recipient_key: ExpandedKemKey,
    envelope: BufferLike,
    aad: Optional[BufferLike] = b"",
    policy: Optional[Policy] = None,
    expected_sender_vk: Optional[BufferLike] = None,
) -> bytes:
    """Open and authenticate a ``0x02 MultiRecip`` envelope using a cached :class:`ExpandedKemKey`."""
    return _open_expanded_common(
        "ctai_multi_open_expanded",
        recipient_key=recipient_key,
        envelope=envelope,
        aad=aad,
        policy=policy,
        expected_sender_vk=expected_sender_vk,
    )


def seal_prepared(
    sender_key: PreparedSigKey,
    recipient_ek: BufferLike,
    plaintext: BufferLike,
    aad: Optional[BufferLike] = b"",
    policy: Optional[Policy] = None,
) -> bytes:
    """Seal a signed ``0x01 SingleRecip`` envelope using a cached :class:`PreparedSigKey`."""
    if not isinstance(sender_key, PreparedSigKey):
        raise TypeError(f"sender_key must be a PreparedSigKey, got {type(sender_key).__name__}")
    lib = get_lib()
    c_policy = _to_c_policy(policy)
    key_handle = sender_key._acquire_handle()
    try:
        with CArgScope() as scope:
            ek_ptr, ek_len, ek_keepalive = to_c_bytes(
                recipient_ek,
                name="recipient_ek",
                empty_as_non_null=True,
            )
            scope.track(ek_keepalive)
            pt_ptr, pt_len, pt_keepalive = to_c_bytes(plaintext, name="plaintext")
            scope.track(pt_keepalive)
            aad_ptr, aad_len, aad_keepalive = to_c_bytes(aad, name="aad", allow_none=True)
            scope.track(aad_keepalive)

            out_buf = CtaiBuffer()
            try:
                status = lib.ctai_seal_prepared(
                    key_handle,
                    ctypes.byref(c_policy),
                    ek_ptr,
                    ek_len,
                    pt_ptr,
                    pt_len,
                    aad_ptr,
                    aad_len,
                    ctypes.byref(out_buf),
                )
                _check_status(lib, status)
                return buffer_to_bytes(out_buf)
            finally:
                lib.ctai_buffer_free(ctypes.byref(out_buf))
    finally:
        sender_key._release_handle()


def multi_seal_prepared(
    sender_key: PreparedSigKey,
    recipient_eks: Iterable[BufferLike],
    plaintext: BufferLike,
    aad: Optional[BufferLike] = b"",
    recipient_mode: int = RecipientMode.ROUTING_HINT,
    policy: Optional[Policy] = None,
) -> bytes:
    """Seal a signed ``0x02 MultiRecip`` broadcast envelope using a cached :class:`PreparedSigKey`."""
    if not isinstance(sender_key, PreparedSigKey):
        raise TypeError(f"sender_key must be a PreparedSigKey, got {type(sender_key).__name__}")
    lib = get_lib()
    mode_u32 = _validate_uint(recipient_mode, bits=32, name="recipient_mode")
    c_policy = _to_c_policy(policy)

    ek_inputs: list[BufferLike] = []
    for ek in recipient_eks:
        if len(ek_inputs) >= _MAX_RECIPIENTS:
            raise MalformedHeaderError(
                CTAI_ERR_MALFORMED_HEADER,
                f"recipient_eks count exceeds maximum ({_MAX_RECIPIENTS})",
            )
        ek_inputs.append(ek)

    recip_count = len(ek_inputs)
    key_handle = sender_key._acquire_handle()
    try:
        with CArgScope() as scope:
            if recip_count > 0:
                slices_array: Any = _build_byte_slices(
                    ek_inputs,
                    name="recipient_eks",
                    scope=scope,
                    empty_as_non_null=True,
                )
            else:
                slices_array = EMPTY_SLICE_SENTINEL_PTR

            pt_ptr, pt_len, pt_keepalive = to_c_bytes(plaintext, name="plaintext")
            scope.track(pt_keepalive)
            aad_ptr, aad_len, aad_keepalive = to_c_bytes(aad, name="aad", allow_none=True)
            scope.track(aad_keepalive)

            out_buf = CtaiBuffer()
            try:
                status = lib.ctai_multi_seal_prepared(
                    key_handle,
                    ctypes.byref(c_policy),
                    slices_array,
                    recip_count,
                    mode_u32,
                    pt_ptr,
                    pt_len,
                    aad_ptr,
                    aad_len,
                    ctypes.byref(out_buf),
                )
                _check_status(lib, status)
                return buffer_to_bytes(out_buf)
            finally:
                lib.ctai_buffer_free(ctypes.byref(out_buf))
    finally:
        sender_key._release_handle()


def sign_prepared(
    sender_key: PreparedSigKey,
    message: BufferLike,
    aad: Optional[BufferLike] = b"",
    detached: bool = False,
    policy: Optional[Policy] = None,
) -> bytes:
    """Create a ``0x03 Signed`` attached or detached signature using a cached :class:`PreparedSigKey`."""
    if not isinstance(sender_key, PreparedSigKey):
        raise TypeError(f"sender_key must be a PreparedSigKey, got {type(sender_key).__name__}")
    lib = get_lib()
    c_policy = _to_c_policy(policy)
    key_handle = sender_key._acquire_handle()
    try:
        with CArgScope() as scope:
            msg_ptr, msg_len, msg_keepalive = to_c_bytes(message, name="message")
            scope.track(msg_keepalive)
            aad_ptr, aad_len, aad_keepalive = to_c_bytes(aad, name="aad", allow_none=True)
            scope.track(aad_keepalive)

            out_buf = CtaiBuffer()
            try:
                status = lib.ctai_sign_prepared(
                    key_handle,
                    ctypes.byref(c_policy),
                    msg_ptr,
                    msg_len,
                    aad_ptr,
                    aad_len,
                    1 if detached else 0,
                    ctypes.byref(out_buf),
                )
                _check_status(lib, status)
                return buffer_to_bytes(out_buf)
            finally:
                lib.ctai_buffer_free(ctypes.byref(out_buf))
    finally:
        sender_key._release_handle()


def _collect_batch_items(
    items: Iterable[Any],
    *,
    name: str,
    expected_len: Optional[int] = None,
) -> list[Any]:
    if isinstance(items, (bytes, bytearray, memoryview, str)):
        raise TypeError(f"{name} must be an iterable of buffers, not {type(items).__name__}")
    collected: list[Any] = []
    limit = _MAX_BATCH_COUNT if expected_len is None else expected_len
    for item in items:
        if len(collected) >= limit:
            if expected_len is not None:
                raise InvalidArgumentError(
                    CTAI_ERR_INVALID_ARGUMENT,
                    f"{name} length exceeds envelopes count ({expected_len})",
                )
            raise InvalidArgumentError(
                CTAI_ERR_INVALID_ARGUMENT,
                f"{name} count exceeds maximum batch size ({_MAX_BATCH_COUNT})",
            )
        collected.append(item)
    if expected_len is not None and len(collected) != expected_len:
        raise InvalidArgumentError(
            CTAI_ERR_INVALID_ARGUMENT,
            f"{name} length ({len(collected)}) must match envelopes count ({expected_len})",
        )
    return collected


def _build_byte_slices(
    items: list[Any],
    *,
    name: str,
    scope: CArgScope,
    allow_none: bool = False,
    empty_as_non_null: bool = False,
) -> Any:
    slices = (CtaiByteSlice * len(items))()
    for idx, item in enumerate(items):
        ptr, length, owner = to_c_bytes(
            item,
            name=f"{name}[{idx}]",
            allow_none=allow_none,
            empty_as_non_null=empty_as_non_null,
        )
        scope.track(owner)
        slices[idx].ptr = ptr
        slices[idx].len = length
    return slices


def open_batch_expanded(
    recipient_key: ExpandedKemKey,
    envelopes: Iterable[BufferLike],
    aads: Optional[Iterable[Optional[BufferLike]]] = None,
    policy: Optional[Policy] = None,
    expected_sender_vk: Optional[BufferLike] = None,
) -> list[tuple[int, Optional[bytes]]]:
    """Open up to 65,536 ``0x01 SingleRecip`` envelopes in a single multi-core FFI crossing.

    Returns a list of ``(status_code, plaintext_or_none)`` tuples matching ``envelopes``.
    Every native ``CtaiBuffer`` is guaranteed to be zeroized and freed in ``finally``.
    """
    if not isinstance(recipient_key, ExpandedKemKey):
        raise TypeError(
            f"recipient_key must be an ExpandedKemKey, got {type(recipient_key).__name__}"
        )
    lib = get_lib()
    c_policy = _to_c_policy(policy)
    env_list = _collect_batch_items(envelopes, name="envelopes")
    count = len(env_list)
    aad_list = (
        None
        if aads is None
        else _collect_batch_items(aads, name="aads", expected_len=count)
    )

    key_handle = recipient_key._acquire_handle()
    try:
        with CArgScope() as scope:
            vk_ptr, vk_len, vk_keepalive = to_c_bytes(
                expected_sender_vk,
                name="expected_sender_vk",
                allow_none=True,
                empty_as_non_null=True,
            )
            scope.track(vk_keepalive)

            if count == 0:
                status = lib.ctai_open_batch_expanded(
                    key_handle,
                    ctypes.byref(c_policy),
                    vk_ptr,
                    vk_len,
                    None,
                    None,
                    0,
                    None,
                    None,
                )
                _check_status(lib, status)
                return []

            env_slices = _build_byte_slices(env_list, name="envelopes", scope=scope)
            aad_slices = (
                None
                if aad_list is None
                else _build_byte_slices(aad_list, name="aads", scope=scope, allow_none=True)
            )

            out_bufs = (CtaiBuffer * count)()
            out_statuses = (ctypes.c_int32 * count)()
            try:
                status = lib.ctai_open_batch_expanded(
                    key_handle,
                    ctypes.byref(c_policy),
                    vk_ptr,
                    vk_len,
                    env_slices,
                    aad_slices,
                    count,
                    out_bufs,
                    out_statuses,
                )
                _check_status(lib, status)
                results: list[tuple[int, Optional[bytes]]] = []
                for idx in range(count):
                    item_status = int(out_statuses[idx])
                    if item_status == CTAI_OK:
                        results.append((_coerce_status(item_status), buffer_to_bytes(out_bufs[idx])))
                    else:
                        results.append((_coerce_status(item_status), None))
                return results
            finally:
                for idx in range(count):
                    lib.ctai_buffer_free(ctypes.byref(out_bufs[idx]))
    finally:
        recipient_key._release_handle()


def verify_batch(
    sender_vk: BufferLike,
    envelopes: Iterable[BufferLike],
    detached_msgs: Optional[Iterable[Optional[BufferLike]]] = None,
    aads: Optional[Iterable[Optional[BufferLike]]] = None,
    suite: int = Suite.DEFAULT,
    policy: Optional[Policy] = None,
) -> list[int]:
    """Verify up to 65,536 ``0x03 Signed`` envelopes in a single multi-core FFI crossing.

    Parses ``sender_vk`` once and returns per-envelope status codes (``StatusCode.OK == 0``
    for valid signatures).
    """
    lib = get_lib()
    suite_u16 = _validate_uint(suite, bits=16, name="suite")
    c_policy = _to_c_policy(policy)
    env_list = _collect_batch_items(envelopes, name="envelopes")
    count = len(env_list)
    det_list = (
        None
        if detached_msgs is None
        else _collect_batch_items(detached_msgs, name="detached_msgs", expected_len=count)
    )
    aad_list = (
        None
        if aads is None
        else _collect_batch_items(aads, name="aads", expected_len=count)
    )

    with CArgScope() as scope:
        vk_ptr, vk_len, vk_keepalive = to_c_bytes(
            sender_vk,
            name="sender_vk",
            empty_as_non_null=True,
        )
        scope.track(vk_keepalive)

        if count == 0:
            status = lib.ctai_verify_batch(
                suite_u16,
                ctypes.byref(c_policy),
                vk_ptr,
                vk_len,
                None,
                None,
                None,
                0,
                None,
            )
            _check_status(lib, status)
            return []

        env_slices = _build_byte_slices(env_list, name="envelopes", scope=scope)
        det_slices = (
            None
            if det_list is None
            else _build_byte_slices(
                det_list,
                name="detached_msgs",
                scope=scope,
                allow_none=True,
                empty_as_non_null=True,
            )
        )
        aad_slices = (
            None
            if aad_list is None
            else _build_byte_slices(aad_list, name="aads", scope=scope, allow_none=True)
        )

        out_statuses = (ctypes.c_int32 * count)()
        status = lib.ctai_verify_batch(
            suite_u16,
            ctypes.byref(c_policy),
            vk_ptr,
            vk_len,
            env_slices,
            det_slices,
            aad_slices,
            count,
            out_statuses,
        )
        _check_status(lib, status)
        return [_coerce_status(int(out_statuses[idx])) for idx in range(count)]


# ---------------------------------------------------------------------------
# Cleartext Header Inspection
# ---------------------------------------------------------------------------


def inspect_header(envelope: BufferLike) -> HeaderInfo:
    """Parse cleartext ``CTAI-PQ-ENV v1`` header metadata without authenticating payload."""
    lib = get_lib()
    with CArgScope() as scope:
        env_ptr, env_len, env_keepalive = to_c_bytes(envelope, name="envelope")
        scope.track(env_keepalive)
        info = CtaiHeaderInfo()
        status = lib.ctai_inspect_header(env_ptr, env_len, ctypes.byref(info))
        _check_status(lib, status)
        return HeaderInfo(
            suite_id=_coerce_suite(info.suite_id),
            envelope_type=_coerce_envelope_type(info.envelope_type),
            flags=int(info.flags),
            key_epoch=int(info.key_epoch),
        )


__all__ = [
    "AuthenticationFailedError",
    "BufferTooSmallError",
    "CtaiError",
    "EntropyFailureError",
    "EnvelopeType",
    "ExpandedKemKey",
    "FLAG_ATTACHED_SIG",
    "FLAG_DETACHED_SIG",
    "FLAG_NONE",
    "FaultDetectedError",
    "HeaderInfo",
    "InternalPanicError",
    "InvalidArgumentError",
    "InvalidKeyLengthError",
    "KemKeypair",
    "KeyEpochExpiredError",
    "MalformedHeaderError",
    "NullPointerError",
    "Policy",
    "PolicyPreset",
    "PolicyViolationError",
    "PreparedSigKey",
    "RecipientMode",
    "SEED_BYTES",
    "SigKeypair",
    "StatusCode",
    "StreamOpener",
    "StreamSealer",
    "StreamStateViolationError",
    "Suite",
    "expand_kem_key",
    "inspect_header",
    "kem_keygen",
    "multi_open",
    "multi_open_expanded",
    "multi_seal",
    "multi_seal_prepared",
    "open_batch_expanded",
    "open_envelope",
    "open_expanded",
    "prepare_sig_key",
    "seal",
    "seal_prepared",
    "sig_keygen",
    "sign",
    "sign_prepared",
    "status_message",
    "verify",
    "verify_batch",
    "version",
]
