"""CTQC Python SDK (``CTAI-PQ-ENV v1``).

Zero-dependency ctypes bindings around the Rust ``ctai-ffi`` C ABI:

* Key generation (``kem_keygen``, ``sig_keygen``) across all 5 suites
* ``0x01 SingleRecip`` Sign-then-Encrypt (``seal`` / ``open_envelope``)
* ``0x02 MultiRecip`` broadcast (``multi_seal`` / ``multi_open``)
* ``0x03 Signed`` attached & detached signatures (``sign`` / ``verify``)
* ``0x04 StreamChunk`` stateful streaming AEAD (``StreamSealer`` / ``StreamOpener``)
* ``0x05 SessionChannel`` 1-RTT bidirectional PQ session channel (``SessionChannel`` / ``SessionPending`` / ``SessionPendingRekey``)
* ``0x07 MerkleBatchSigned`` blinded RFC 9162 Merkle-batched dual-PQC signatures (``MerkleBatch`` / ``VerifiedMerkleRoot``)
* Cleartext header metadata inspection (``inspect_header``)
"""

from __future__ import annotations

import collections.abc
import ctypes
import threading
from dataclasses import dataclass
from enum import IntEnum
from typing import Any, Callable, Dict, Iterable, Mapping, Optional, Sequence, Type, Union

from ._ffi import (
    CTAI_CTX_SCHEMA_CUSTOM,
    CTAI_CTX_SCHEMA_STANDARD_OBJECT_V1,
    CTAI_CTX_SCHEMA_STANDARD_RPC_V1,
    CTAI_DEFAULT_ATOMIC_STREAM_MAX_BYTES,
    CTAI_ENV_MERKLE_BATCH_SIGNED,
    CTAI_ENV_MULTI_RECIP,
    CTAI_ENV_SEEKABLE_ARCHIVE,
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
    CTAI_MAX_MERKLE_AGGREGATE_BYTES,
    CTAI_MAX_MERKLE_BATCH_LEAVES,
    CTAI_OK,
    CTAI_POLICY_CNSA2_STRICT_OPT_IN,
    CTAI_POLICY_INTEROP_XWING,
    CTAI_POLICY_PRODUCTION_V1_ANY,
    CTAI_POLICY_PRODUCTION_V1_COMPACT,
    CTAI_POLICY_PRODUCTION_V1_SOVEREIGN,
    CTAI_POLICY_SOVEREIGN_BALANCED_NON_MRAE,
    CTAI_POLICY_SOVEREIGN_MAX,
    CTAI_POLICY_SOVEREIGN_MAX_NON_LATTICE,
    CTAI_POLICY_SOVEREIGN_STREAM_HFT,
    CTAI_RECIPIENT_ANONYMOUS,
    CTAI_RECIPIENT_ROUTING_HINT,
    CTAI_SEED_BYTES,
    CTAI_SESSION_KEY_PHASE_MAX,
    CTAI_SESSION_KEY_PHASE_MIN,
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
    CtaiAtomicStreamOpenerHandle,
    CtaiBuffer,
    CtaiByteSlice,
    CtaiContextEntry,
    CtaiExpandedKemKeyHandle,
    CtaiHeaderInfo,
    CtaiMerkleBatchHandle,
    CtaiMerkleVerifiedRootHandle,
    CtaiPolicy,
    CtaiPreparedSigKeyHandle,
    CtaiSessionChannelHandle,
    CtaiSessionPendingHandle,
    CtaiSessionPendingRekeyHandle,
    CtaiStreamOpenerHandle,
    CtaiStreamSealerHandle,
    EMPTY_SLICE_SENTINEL_PTR,
    ExclusiveOutBuffer,
    WritableBufferLike,
    _WipeableCBuffer,
    buffer_to_bytes,
    get_lib,
    status_message_from_lib,
    to_c_bytes,
)

# ---------------------------------------------------------------------------
# Public Constants & Enumerations
# ---------------------------------------------------------------------------

SEED_BYTES: int = CTAI_SEED_BYTES
SESSION_KEY_PHASE_MIN: int = CTAI_SESSION_KEY_PHASE_MIN
SESSION_KEY_PHASE_MAX: int = CTAI_SESSION_KEY_PHASE_MAX
MAX_MERKLE_BATCH_LEAVES: int = CTAI_MAX_MERKLE_BATCH_LEAVES
MAX_MERKLE_AGGREGATE_BYTES: int = CTAI_MAX_MERKLE_AGGREGATE_BYTES
CTX_SCHEMA_CUSTOM: int = CTAI_CTX_SCHEMA_CUSTOM
CTX_SCHEMA_STANDARD_OBJECT_V1: int = CTAI_CTX_SCHEMA_STANDARD_OBJECT_V1
CTX_SCHEMA_STANDARD_RPC_V1: int = CTAI_CTX_SCHEMA_STANDARD_RPC_V1
DEFAULT_ATOMIC_STREAM_MAX_BYTES: int = CTAI_DEFAULT_ATOMIC_STREAM_MAX_BYTES
STANDARD_OBJECT_V1_KEYS: tuple[str, ...] = (
    "tenant",
    "application",
    "purpose",
    "record_type",
    "object_id",
    "policy_version",
)
STANDARD_RPC_V1_KEYS: tuple[str, ...] = (
    "tenant",
    "application",
    "purpose",
    "record_type",
    "object_id",
    "policy_version",
    "message_id",
    "expires_at_unix",
)
FLAG_NONE: int = 0x0000
FLAG_ATTACHED_SIG: int = CTAI_FLAG_ATTACHED_SIG
FLAG_DETACHED_SIG: int = CTAI_FLAG_DETACHED_SIG
POLICY_PRODUCTION_V1_SOVEREIGN: int = CTAI_POLICY_PRODUCTION_V1_SOVEREIGN
POLICY_PRODUCTION_V1_COMPACT: int = CTAI_POLICY_PRODUCTION_V1_COMPACT
POLICY_PRODUCTION_V1_ANY: int = CTAI_POLICY_PRODUCTION_V1_ANY
_MAX_RECIPIENTS: int = 64
_MAX_BATCH_COUNT: int = 65_536
_MAX_CTX_ENTRIES: int = 65_535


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
    PRODUCTION_V1_SOVEREIGN = CTAI_POLICY_PRODUCTION_V1_SOVEREIGN
    PRODUCTION_V1_COMPACT = CTAI_POLICY_PRODUCTION_V1_COMPACT
    PRODUCTION_V1_ANY = CTAI_POLICY_PRODUCTION_V1_ANY


PRODUCTION_V1_PRESETS: frozenset[PolicyPreset] = frozenset(
    {
        PolicyPreset.PRODUCTION_V1_SOVEREIGN,
        PolicyPreset.PRODUCTION_V1_COMPACT,
        PolicyPreset.PRODUCTION_V1_ANY,
    }
)


class RecipientMode(IntEnum):
    """Recipient slot identification mode for ``0x02 MultiRecip`` envelopes."""

    ROUTING_HINT = CTAI_RECIPIENT_ROUTING_HINT
    ANONYMOUS = CTAI_RECIPIENT_ANONYMOUS


class EnvelopeType(IntEnum):
    """Wire envelope type identifiers (``0x01..0x05``, ``0x07..0x08``)."""

    SINGLE_RECIP = CTAI_ENV_SINGLE_RECIP
    MULTI_RECIP = CTAI_ENV_MULTI_RECIP
    SIGNED = CTAI_ENV_SIGNED
    STREAM_CHUNK = CTAI_ENV_STREAM_CHUNK
    SESSION_CHANNEL = CTAI_ENV_SESSION_CHANNEL
    MERKLE_BATCH_SIGNED = CTAI_ENV_MERKLE_BATCH_SIGNED
    SEEKABLE_ARCHIVE = CTAI_ENV_SEEKABLE_ARCHIVE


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

    @property
    def required_length(self) -> Optional[int]:
        """Alias for :attr:`required_len`."""
        return self.required_len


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

    @classmethod
    def production_v1_sovereign(
        cls,
        min_key_epoch: int = 1,
        require_sender_signature: bool = False,
    ) -> Policy:
        """Strict ``ctqc.prod.v1`` sovereign allowlist: accepts ONLY ``0x0102`` over ``0x01``–``0x04``."""
        return cls(
            preset=PolicyPreset.PRODUCTION_V1_SOVEREIGN,
            min_key_epoch=min_key_epoch,
            require_sender_signature=require_sender_signature,
        )

    @classmethod
    def production_v1_compact(
        cls,
        min_key_epoch: int = 1,
        require_sender_signature: bool = False,
    ) -> Policy:
        """Strict ``ctqc.prod.v1`` compact allowlist: accepts ONLY ``0x0201`` over ``0x01``–``0x04``."""
        return cls(
            preset=PolicyPreset.PRODUCTION_V1_COMPACT,
            min_key_epoch=min_key_epoch,
            require_sender_signature=require_sender_signature,
        )

    @classmethod
    def production_v1_any(
        cls,
        min_key_epoch: int = 1,
        require_sender_signature: bool = False,
    ) -> Policy:
        """Strict ``ctqc.prod.v1`` allowlist: accepts ONLY ``{0x0102, 0x0201}`` over ``0x01``–``0x04``."""
        return cls(
            preset=PolicyPreset.PRODUCTION_V1_ANY,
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
        """Encrypt and authenticate the next sequential chunk into ``out_buf``."""
        with self._lock:
            if not self._handle:
                raise StreamStateViolationError(
                    CTAI_ERR_STREAM_STATE_VIOLATION,
                    "stream sealer is closed",
                )
            with CArgScope() as scope, ExclusiveOutBuffer(out_buf, name="out_buf") as out:
                pt_ptr, pt_len, pt_keepalive = to_c_bytes(plaintext, name="plaintext")
                scope.track(pt_keepalive)
                out_len = ctypes.c_size_t(0)
                status = self._lib.ctai_stream_sealer_seal_chunk_into(
                    self._handle,
                    pt_ptr,
                    pt_len,
                    1 if is_final else 0,
                    out.ptr,
                    out.cap,
                    ctypes.byref(out_len),
                )
                written = int(out_len.value)
                if status == CTAI_OK:
                    out.commit(written)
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
        """Authenticate and decrypt the next sequential stream chunk into ``out_buf``."""
        with self._lock:
            if not self._handle:
                raise StreamStateViolationError(
                    CTAI_ERR_STREAM_STATE_VIOLATION,
                    "stream opener is closed",
                )
            with CArgScope() as scope, ExclusiveOutBuffer(out_buf, name="out_buf") as out:
                chunk_ptr, chunk_len, chunk_keepalive = to_c_bytes(chunk, name="chunk")
                scope.track(chunk_keepalive)
                out_len = ctypes.c_size_t(0)
                status = self._lib.ctai_stream_opener_open_chunk_into(
                    self._handle,
                    chunk_ptr,
                    chunk_len,
                    out.ptr,
                    out.cap,
                    ctypes.byref(out_len),
                )
                written = int(out_len.value)
                if status == CTAI_OK:
                    out.commit(written)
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
    items: Sequence[Any],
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


# ---------------------------------------------------------------------------
# 0x05 Bidirectional Session Channel & 0x07 Merkle-Batched Signatures
# ---------------------------------------------------------------------------


class _OwnedHandle:
    """Thread-safe native handle lifecycle container guarded by ``threading.RLock``."""

    _lock: threading.RLock
    _lib: ctypes.CDLL
    _free_fn: Callable[[Any], None]
    _handle: Optional[Any]

    def __init__(self) -> None:
        raise TypeError(
            f"{type(self).__name__} cannot be instantiated directly; use its classmethod constructor"
        )

    @classmethod
    def _from_handle(
        cls,
        handle: Any,
        lib: ctypes.CDLL,
        free_fn: Callable[[Any], None],
    ) -> Any:
        instance = cls.__new__(cls)
        instance._lock = threading.RLock()
        instance._lib = lib
        instance._free_fn = free_fn
        instance._handle = handle
        return instance

    @property
    def closed(self) -> bool:
        """Return ``True`` once the native handle has been released."""
        lock = getattr(self, "_lock", None)
        if lock is None:
            return True
        with lock:
            return not self._handle

    def close(self) -> None:
        """Zeroize and release the native handle (idempotent, thread-safe)."""
        lock = getattr(self, "_lock", None)
        if lock is None:
            return
        with lock:
            handle = getattr(self, "_handle", None)
            free_fn = getattr(self, "_free_fn", None)
            if handle and free_fn is not None:
                self._handle = None
                free_fn(handle)

    def __enter__(self) -> Any:
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        self.close()

    def __del__(self) -> None:
        try:
            self.close()
        except Exception:
            pass

    def __repr__(self) -> str:
        return f"{type(self).__name__}(closed={self.closed})"


@dataclass(frozen=True)
class SessionInfo:
    """Live metadata snapshot returned by :meth:`SessionChannel.info`."""

    suite_id: Union[Suite, int]
    pq_rekey_epoch: int
    tx_phase_generation: int
    rx_phase_generation: int


class SessionPending(_OwnedHandle):
    """Half-open ``0x05 SessionChannel`` initiator handshake handle."""

    def finish(self, server_hello: BufferLike) -> SessionChannel:
        """Authenticate Flight 2 (``server_hello``) and return the active :class:`SessionChannel`.

        Consumes and frees this pending handle regardless of whether authentication succeeds.
        """
        with self._lock:
            if not self._handle:
                raise StreamStateViolationError(
                    CTAI_ERR_STREAM_STATE_VIOLATION,
                    "session pending handle is closed",
                )
            with CArgScope() as scope:
                sh_ptr, sh_len, sh_ka = to_c_bytes(server_hello, name="server_hello")
                scope.track(sh_ka)
                out_channel = ctypes.POINTER(CtaiSessionChannelHandle)()
                owned_channel: Optional[Any] = None
                try:
                    try:
                        status = self._lib.ctai_session_finish_initiator(
                            self._handle,
                            sh_ptr,
                            sh_len,
                            ctypes.byref(out_channel),
                        )
                        if status == CTAI_OK:
                            owned_channel = out_channel
                    finally:
                        self.close()
                    _check_status(self._lib, status)
                    channel = SessionChannel._from_handle(
                        owned_channel,
                        self._lib,
                        self._lib.ctai_session_channel_free,
                    )
                    owned_channel = None
                    return channel
                except BaseException:
                    if owned_channel:
                        self._lib.ctai_session_channel_free(owned_channel)
                    raise

    def __enter__(self) -> SessionPending:
        return self


class SessionPendingRekey(_OwnedHandle):
    """Pending initiator-owned PQ PCS rekey handle for :class:`SessionChannel`."""

    def __enter__(self) -> SessionPendingRekey:
        return self


class SessionChannel(_OwnedHandle):
    """Bidirectional ``0x05 SessionChannel`` with Key Phase rotation and async PQ PCS rekey."""

    @classmethod
    def initiate(
        cls,
        responder_ek: BufferLike,
        *,
        suite_id: int = Suite.DEFAULT,
        policy: Optional[Policy] = None,
        aad: Optional[BufferLike] = b"",
    ) -> tuple[SessionPending, bytes]:
        """Initiate Flight 1 of a 1-RTT ``0x05 SessionChannel`` handshake."""
        lib = get_lib()
        suite_u16 = _validate_uint(suite_id, bits=16, name="suite_id")
        c_policy = _to_c_policy(policy)

        with CArgScope() as scope:
            ek_ptr, ek_len, ek_ka = to_c_bytes(
                responder_ek,
                name="responder_ek",
                empty_as_non_null=True,
            )
            scope.track(ek_ka)
            aad_ptr, aad_len, aad_ka = to_c_bytes(aad, name="aad", allow_none=True)
            scope.track(aad_ka)

            out_pending = ctypes.POINTER(CtaiSessionPendingHandle)()
            out_client_hello = CtaiBuffer()
            owned_pending: Optional[Any] = None
            try:
                status = lib.ctai_session_initiate(
                    suite_u16,
                    ctypes.byref(c_policy),
                    ek_ptr,
                    ek_len,
                    aad_ptr,
                    aad_len,
                    ctypes.byref(out_pending),
                    ctypes.byref(out_client_hello),
                )
                _check_status(lib, status)
                owned_pending = out_pending
                client_hello = buffer_to_bytes(out_client_hello)
                pending = SessionPending._from_handle(
                    owned_pending,
                    lib,
                    lib.ctai_session_pending_free,
                )
                owned_pending = None
                return pending, client_hello
            except BaseException:
                if owned_pending:
                    lib.ctai_session_pending_free(owned_pending)
                raise
            finally:
                lib.ctai_buffer_free(ctypes.byref(out_client_hello))

    @classmethod
    def accept_expanded(
        cls,
        responder_key: ExpandedKemKey,
        client_hello: BufferLike,
        *,
        suite_id: Optional[int] = None,
        policy: Optional[Policy] = None,
        aad: Optional[BufferLike] = b"",
    ) -> tuple[SessionChannel, bytes]:
        """Accept Flight 1 (``client_hello``) using a cached :class:`ExpandedKemKey`."""
        if not isinstance(responder_key, ExpandedKemKey):
            raise TypeError(
                f"responder_key must be an ExpandedKemKey, got {type(responder_key).__name__}"
            )
        lib = get_lib()
        resolved_suite = responder_key.suite_id if suite_id is None else suite_id
        suite_u16 = _validate_uint(resolved_suite, bits=16, name="suite_id")
        c_policy = _to_c_policy(policy)

        owned_channel: Optional[Any] = None
        try:
            key_handle = responder_key._acquire_handle()
            try:
                with CArgScope() as scope:
                    ch_ptr, ch_len, ch_ka = to_c_bytes(client_hello, name="client_hello")
                    scope.track(ch_ka)
                    aad_ptr, aad_len, aad_ka = to_c_bytes(aad, name="aad", allow_none=True)
                    scope.track(aad_ka)

                    out_channel = ctypes.POINTER(CtaiSessionChannelHandle)()
                    out_server_hello = CtaiBuffer()
                    try:
                        status = lib.ctai_session_accept_expanded(
                            suite_u16,
                            ctypes.byref(c_policy),
                            key_handle,
                            ch_ptr,
                            ch_len,
                            aad_ptr,
                            aad_len,
                            ctypes.byref(out_channel),
                            ctypes.byref(out_server_hello),
                        )
                        _check_status(lib, status)
                        owned_channel = out_channel
                        server_hello = buffer_to_bytes(out_server_hello)
                    finally:
                        lib.ctai_buffer_free(ctypes.byref(out_server_hello))
            finally:
                responder_key._release_handle()

            channel = cls._from_handle(owned_channel, lib, lib.ctai_session_channel_free)
            owned_channel = None
            return channel, server_hello
        except BaseException:
            if owned_channel:
                lib.ctai_session_channel_free(owned_channel)
            raise

    def set_key_phase_limit(self, limit: int) -> None:
        """Configure the symmetric Key Phase rotation threshold (``64..=1,048,576`` frames)."""
        limit_u64 = _validate_uint(limit, bits=64, name="limit")
        with self._lock:
            if not self._handle:
                raise StreamStateViolationError(
                    CTAI_ERR_STREAM_STATE_VIOLATION,
                    "session channel is closed",
                )
            status = self._lib.ctai_session_set_key_phase_limit(self._handle, limit_u64)
            _check_status(self._lib, status)

    def frame_wire_len(self, plaintext_len: int) -> int:
        """Return the exact wire byte length produced when sealing ``plaintext_len`` bytes."""
        pt_len = _validate_uint(
            plaintext_len,
            bits=ctypes.sizeof(ctypes.c_size_t) * 8,
            name="plaintext_len",
        )
        with self._lock:
            if not self._handle:
                raise StreamStateViolationError(
                    CTAI_ERR_STREAM_STATE_VIOLATION,
                    "session channel is closed",
                )
            out_wire_len = ctypes.c_size_t(0)
            status = self._lib.ctai_session_frame_wire_len(
                self._handle,
                pt_len,
                ctypes.byref(out_wire_len),
            )
            _check_status(self._lib, status)
            return int(out_wire_len.value)

    def seal_frame_into(self, plaintext: BufferLike, out_buf: WritableBufferLike) -> int:
        """Seal ``plaintext`` directly into ``out_buf``, returning written byte length."""
        with self._lock:
            if not self._handle:
                raise StreamStateViolationError(
                    CTAI_ERR_STREAM_STATE_VIOLATION,
                    "session channel is closed",
                )
            with CArgScope() as scope, ExclusiveOutBuffer(out_buf, name="out_buf") as out:
                pt_ptr, pt_len, pt_ka = to_c_bytes(plaintext, name="plaintext")
                scope.track(pt_ka)
                out_written = ctypes.c_size_t(0)
                status = self._lib.ctai_session_seal_frame_into(
                    self._handle,
                    pt_ptr,
                    pt_len,
                    out.ptr,
                    out.cap,
                    ctypes.byref(out_written),
                )
                written = int(out_written.value)
                if status == CTAI_OK:
                    out.commit(written)
            if status == CTAI_ERR_BUFFER_TOO_SMALL:
                raise BufferTooSmallError(
                    CTAI_ERR_BUFFER_TOO_SMALL,
                    status_message_from_lib(self._lib, status),
                    required_len=written,
                )
            _check_status(self._lib, status)
            return written

    def seal_frame(self, plaintext: BufferLike) -> bytes:
        """Seal ``plaintext`` into a newly allocated ``0x05 SessionChannel`` frame."""
        with self._lock:
            if not self._handle:
                raise StreamStateViolationError(
                    CTAI_ERR_STREAM_STATE_VIOLATION,
                    "session channel is closed",
                )
            with CArgScope() as scope:
                pt_ptr, pt_len, pt_ka = to_c_bytes(plaintext, name="plaintext")
                scope.track(pt_ka)
                wire_len = ctypes.c_size_t(0)
                status = self._lib.ctai_session_frame_wire_len(
                    self._handle,
                    pt_len,
                    ctypes.byref(wire_len),
                )
                _check_status(self._lib, status)
                cap = int(wire_len.value)
                buf = (ctypes.c_uint8 * cap)()
                scratch = _WipeableCBuffer(buf, cap)
                scope.track(scratch)
                out_ptr = (
                    ctypes.cast(ctypes.addressof(buf), ctypes.POINTER(ctypes.c_uint8))
                    if cap > 0
                    else None
                )
                out_written = ctypes.c_size_t(0)
                status = self._lib.ctai_session_seal_frame_into(
                    self._handle,
                    pt_ptr,
                    pt_len,
                    out_ptr,
                    cap,
                    ctypes.byref(out_written),
                )
                _check_status(self._lib, status)
                written = int(out_written.value)
                return ctypes.string_at(out_ptr, written) if written > 0 else b""

    def open_frame_into(self, frame: BufferLike, out_buf: WritableBufferLike) -> int:
        """Authenticate and decrypt ``frame`` into ``out_buf`` without provisional leakage."""
        with self._lock:
            if not self._handle:
                raise StreamStateViolationError(
                    CTAI_ERR_STREAM_STATE_VIOLATION,
                    "session channel is closed",
                )
            with CArgScope() as scope, ExclusiveOutBuffer(out_buf, name="out_buf") as out:
                frame_ptr, frame_len, frame_ka = to_c_bytes(frame, name="frame")
                scope.track(frame_ka)
                out_written = ctypes.c_size_t(0)
                status = self._lib.ctai_session_open_frame_into(
                    self._handle,
                    frame_ptr,
                    frame_len,
                    out.ptr,
                    out.cap,
                    ctypes.byref(out_written),
                )
                written = int(out_written.value)
                if status == CTAI_OK:
                    out.commit(written)
            if status == CTAI_ERR_BUFFER_TOO_SMALL:
                raise BufferTooSmallError(
                    CTAI_ERR_BUFFER_TOO_SMALL,
                    status_message_from_lib(self._lib, status),
                    required_len=written,
                )
            _check_status(self._lib, status)
            return written

    def open_frame(self, frame: BufferLike) -> bytes:
        """Authenticate and decrypt a ``0x05 SessionChannel`` frame, returning plaintext bytes."""
        with self._lock:
            if not self._handle:
                raise StreamStateViolationError(
                    CTAI_ERR_STREAM_STATE_VIOLATION,
                    "session channel is closed",
                )
            with CArgScope() as scope:
                frame_ptr, frame_len, frame_ka = to_c_bytes(frame, name="frame")
                scope.track(frame_ka)
                out_written = ctypes.c_size_t(0)
                status = self._lib.ctai_session_open_frame_into(
                    self._handle,
                    frame_ptr,
                    frame_len,
                    None,
                    0,
                    ctypes.byref(out_written),
                )
                if status == CTAI_OK:
                    return b""
                if status != CTAI_ERR_BUFFER_TOO_SMALL:
                    _check_status(self._lib, status)
                required = int(out_written.value)
                buf = (ctypes.c_uint8 * required)()
                scratch = _WipeableCBuffer(buf, required)
                scope.track(scratch)
                out_ptr = ctypes.cast(ctypes.addressof(buf), ctypes.POINTER(ctypes.c_uint8))
                out_written.value = 0
                status = self._lib.ctai_session_open_frame_into(
                    self._handle,
                    frame_ptr,
                    frame_len,
                    out_ptr,
                    required,
                    ctypes.byref(out_written),
                )
                _check_status(self._lib, status)
                written = int(out_written.value)
                return ctypes.string_at(out_ptr, written) if written > 0 else b""

    def initiate_pq_rekey(
        self,
        peer_ek: BufferLike,
        *,
        policy: Optional[Policy] = None,
    ) -> tuple[SessionPendingRekey, bytes]:
        """Initiate an initiator-owned single-flight async PQ PCS rekey."""
        c_policy = _to_c_policy(policy)
        with self._lock:
            if not self._handle:
                raise StreamStateViolationError(
                    CTAI_ERR_STREAM_STATE_VIOLATION,
                    "session channel is closed",
                )
            with CArgScope() as scope:
                ek_ptr, ek_len, ek_ka = to_c_bytes(
                    peer_ek,
                    name="peer_ek",
                    empty_as_non_null=True,
                )
                scope.track(ek_ka)
                out_pending_rekey = ctypes.POINTER(CtaiSessionPendingRekeyHandle)()
                out_rekey_wire = CtaiBuffer()
                owned_rekey: Optional[Any] = None
                try:
                    status = self._lib.ctai_session_initiate_pq_rekey(
                        self._handle,
                        ctypes.byref(c_policy),
                        ek_ptr,
                        ek_len,
                        ctypes.byref(out_pending_rekey),
                        ctypes.byref(out_rekey_wire),
                    )
                    _check_status(self._lib, status)
                    owned_rekey = out_pending_rekey
                    rekey_wire = buffer_to_bytes(out_rekey_wire)
                    pending_rekey = SessionPendingRekey._from_handle(
                        owned_rekey,
                        self._lib,
                        self._lib.ctai_session_pending_rekey_free,
                    )
                    owned_rekey = None
                    return pending_rekey, rekey_wire
                except BaseException:
                    if owned_rekey:
                        self._lib.ctai_session_pending_rekey_free(owned_rekey)
                    raise
                finally:
                    self._lib.ctai_buffer_free(ctypes.byref(out_rekey_wire))

    def apply_pq_rekey_expanded(
        self,
        own_key: ExpandedKemKey,
        rekey_wire: BufferLike,
        *,
        policy: Optional[Policy] = None,
    ) -> None:
        """Apply an incoming ``0x05`` PQ PCS rekey control frame on the responder."""
        if not isinstance(own_key, ExpandedKemKey):
            raise TypeError(f"own_key must be an ExpandedKemKey, got {type(own_key).__name__}")
        c_policy = _to_c_policy(policy)
        with self._lock:
            if not self._handle:
                raise StreamStateViolationError(
                    CTAI_ERR_STREAM_STATE_VIOLATION,
                    "session channel is closed",
                )
            key_handle = own_key._acquire_handle()
            try:
                with CArgScope() as scope:
                    wire_ptr, wire_len, wire_ka = to_c_bytes(rekey_wire, name="rekey_wire")
                    scope.track(wire_ka)
                    status = self._lib.ctai_session_apply_pq_rekey_expanded(
                        self._handle,
                        ctypes.byref(c_policy),
                        key_handle,
                        wire_ptr,
                        wire_len,
                    )
                    _check_status(self._lib, status)
            finally:
                own_key._release_handle()

    def activate_pq_rekey(self, pending_rekey: SessionPendingRekey) -> None:
        """Atomically activate a prepared :class:`SessionPendingRekey` on the initiator."""
        if not isinstance(pending_rekey, SessionPendingRekey):
            raise TypeError(
                f"pending_rekey must be a SessionPendingRekey, got {type(pending_rekey).__name__}"
            )
        with self._lock:
            if not self._handle:
                raise StreamStateViolationError(
                    CTAI_ERR_STREAM_STATE_VIOLATION,
                    "session channel is closed",
                )
            with pending_rekey._lock:
                if not pending_rekey._handle:
                    raise StreamStateViolationError(
                        CTAI_ERR_STREAM_STATE_VIOLATION,
                        "session pending rekey handle is closed",
                    )
                status = self._lib.ctai_session_activate_pq_rekey(
                    self._handle,
                    pending_rekey._handle,
                )
                # Rust takes inner state whenever suite matching succeeds (status != INVALID_ARGUMENT).
                if status != CTAI_ERR_INVALID_ARGUMENT:
                    pending_rekey.close()
                _check_status(self._lib, status)

    def cancel_pending_pq_rekey(self) -> None:
        """Cancel an unactivated local PQ PCS rekey on the initiator."""
        with self._lock:
            if not self._handle:
                raise StreamStateViolationError(
                    CTAI_ERR_STREAM_STATE_VIOLATION,
                    "session channel is closed",
                )
            status = self._lib.ctai_session_cancel_pending_pq_rekey(self._handle)
            _check_status(self._lib, status)

    def info(self) -> SessionInfo:
        """Query live session metadata (suite, PQ rekey epoch, TX/RX phase generations)."""
        with self._lock:
            if not self._handle:
                raise StreamStateViolationError(
                    CTAI_ERR_STREAM_STATE_VIOLATION,
                    "session channel is closed",
                )
            out_suite = ctypes.c_uint16(0)
            out_epoch = ctypes.c_uint32(0)
            out_tx = ctypes.c_uint64(0)
            out_rx = ctypes.c_uint64(0)
            status = self._lib.ctai_session_info(
                self._handle,
                ctypes.byref(out_suite),
                ctypes.byref(out_epoch),
                ctypes.byref(out_tx),
                ctypes.byref(out_rx),
            )
            _check_status(self._lib, status)
            return SessionInfo(
                suite_id=_coerce_suite(int(out_suite.value)),
                pq_rekey_epoch=int(out_epoch.value),
                tx_phase_generation=int(out_tx.value),
                rx_phase_generation=int(out_rx.value),
            )

    @property
    def suite_id(self) -> Union[Suite, int]:
        """Active session suite identifier."""
        return self.info().suite_id

    @property
    def pq_rekey_epoch(self) -> int:
        """Current PQ PCS rekey epoch."""
        return self.info().pq_rekey_epoch

    @property
    def tx_phase_generation(self) -> int:
        """Current transmit symmetric Key Phase generation."""
        return self.info().tx_phase_generation

    @property
    def rx_phase_generation(self) -> int:
        """Current receive symmetric Key Phase generation."""
        return self.info().rx_phase_generation

    def __enter__(self) -> SessionChannel:
        return self


def _snapshot_merkle_messages(messages: Iterable[BufferLike]) -> tuple[bytes, ...]:
    if isinstance(messages, (bytes, bytearray, memoryview, str)):
        raise TypeError(f"messages must be an iterable of buffers, not {type(messages).__name__}")
    collected: list[bytes] = []
    agg_bytes = 0
    for idx, item in enumerate(messages):
        if len(collected) >= CTAI_MAX_MERKLE_BATCH_LEAVES:
            raise InvalidArgumentError(
                CTAI_ERR_INVALID_ARGUMENT,
                f"messages count exceeds maximum ({CTAI_MAX_MERKLE_BATCH_LEAVES})",
            )
        if type(item) is bytes:
            raw = item
        elif isinstance(item, (bytes, bytearray)):
            raw = bytes(item)
        elif isinstance(item, memoryview):
            raw = item.tobytes()
        else:
            raise TypeError(
                f"messages[{idx}] must be bytes, bytearray, or memoryview, got {type(item).__name__}"
            )
        agg_bytes += len(raw)
        if agg_bytes > CTAI_MAX_MERKLE_AGGREGATE_BYTES:
            raise InvalidArgumentError(
                CTAI_ERR_INVALID_ARGUMENT,
                f"messages aggregate size exceeds maximum ({CTAI_MAX_MERKLE_AGGREGATE_BYTES} bytes)",
            )
        collected.append(raw)
    return tuple(collected)


class MerkleBatch(_OwnedHandle):
    """Signed ``0x07 MerkleBatchSigned`` batch handle holding blinded inclusion proofs."""

    @classmethod
    def sign_prepared(
        cls,
        signer_key: PreparedSigKey,
        messages: Iterable[BufferLike],
        *,
        suite_id: Optional[int] = None,
        policy: Optional[Policy] = None,
        aad: Optional[BufferLike] = b"",
    ) -> MerkleBatch:
        """Sign ``1..=65,536`` messages in a single blinded RFC 9162 Merkle batch."""
        if not isinstance(signer_key, PreparedSigKey):
            raise TypeError(
                f"signer_key must be a PreparedSigKey, got {type(signer_key).__name__}"
            )
        lib = get_lib()
        resolved_suite = signer_key.suite_id if suite_id is None else suite_id
        suite_u16 = _validate_uint(resolved_suite, bits=16, name="suite_id")
        c_policy = _to_c_policy(policy)
        msg_tuple = _snapshot_merkle_messages(messages)
        msg_count = len(msg_tuple)

        owned_batch: Optional[Any] = None
        try:
            key_handle = signer_key._acquire_handle()
            try:
                with CArgScope() as scope:
                    if msg_count > 0:
                        slices_array: Any = _build_byte_slices(
                            msg_tuple,
                            name="messages",
                            scope=scope,
                        )
                    else:
                        slices_array = EMPTY_SLICE_SENTINEL_PTR
                    aad_ptr, aad_len, aad_ka = to_c_bytes(aad, name="aad", allow_none=True)
                    scope.track(aad_ka)

                    out_batch = ctypes.POINTER(CtaiMerkleBatchHandle)()
                    status = lib.ctai_merkle_sign_batch_prepared(
                        suite_u16,
                        ctypes.byref(c_policy),
                        key_handle,
                        slices_array,
                        msg_count,
                        aad_ptr,
                        aad_len,
                        ctypes.byref(out_batch),
                    )
                    _check_status(lib, status)
                    owned_batch = out_batch
            finally:
                signer_key._release_handle()

            batch = cls._from_handle(owned_batch, lib, lib.ctai_merkle_batch_free)
            owned_batch = None
            return batch
        except BaseException:
            if owned_batch:
                lib.ctai_merkle_batch_free(owned_batch)
            raise

    def header_wire(self) -> bytes:
        """Return the canonical signed ``0x07`` wire batch header."""
        with self._lock:
            if not self._handle:
                raise RuntimeError("MerkleBatch is closed")
            out_buf = CtaiBuffer()
            try:
                status = self._lib.ctai_merkle_batch_header(self._handle, ctypes.byref(out_buf))
                _check_status(self._lib, status)
                return buffer_to_bytes(out_buf)
            finally:
                self._lib.ctai_buffer_free(ctypes.byref(out_buf))

    def leaf_count(self) -> int:
        """Return the number of leaves signed in this Merkle batch."""
        with self._lock:
            if not self._handle:
                raise RuntimeError("MerkleBatch is closed")
            out_count = ctypes.c_size_t(0)
            status = self._lib.ctai_merkle_batch_leaf_count(
                self._handle,
                ctypes.byref(out_count),
            )
            _check_status(self._lib, status)
            return int(out_count.value)

    def __len__(self) -> int:
        return self.leaf_count()

    def extract_proof(self, leaf_index: int) -> bytes:
        """Extract the canonical ``O(log2 N)`` inclusion proof for ``leaf_index``."""
        leaf_idx = _validate_uint(
            leaf_index,
            bits=ctypes.sizeof(ctypes.c_size_t) * 8,
            name="leaf_index",
        )
        with self._lock:
            if not self._handle:
                raise RuntimeError("MerkleBatch is closed")
            out_buf = CtaiBuffer()
            try:
                status = self._lib.ctai_merkle_batch_extract_proof(
                    self._handle,
                    leaf_idx,
                    ctypes.byref(out_buf),
                )
                _check_status(self._lib, status)
                return buffer_to_bytes(out_buf)
            finally:
                self._lib.ctai_buffer_free(ctypes.byref(out_buf))

    def __enter__(self) -> MerkleBatch:
        return self


class VerifiedMerkleRoot(_OwnedHandle):
    """Authenticated ``0x07 MerkleBatchSigned`` root handle for per-item proof verification."""

    @classmethod
    def verify_header(
        cls,
        sender_vk: BufferLike,
        header_wire: BufferLike,
        *,
        suite_id: int = Suite.DEFAULT,
        policy: Optional[Policy] = None,
        aad: Optional[BufferLike] = b"",
    ) -> VerifiedMerkleRoot:
        """Authenticate a ``0x07`` Merkle batch header once against ``sender_vk`` and ``policy``."""
        lib = get_lib()
        suite_u16 = _validate_uint(suite_id, bits=16, name="suite_id")
        c_policy = _to_c_policy(policy)

        owned_root: Optional[Any] = None
        try:
            with CArgScope() as scope:
                vk_ptr, vk_len, vk_ka = to_c_bytes(
                    sender_vk,
                    name="sender_vk",
                    empty_as_non_null=True,
                )
                scope.track(vk_ka)
                hdr_ptr, hdr_len, hdr_ka = to_c_bytes(header_wire, name="header_wire")
                scope.track(hdr_ka)
                aad_ptr, aad_len, aad_ka = to_c_bytes(aad, name="aad", allow_none=True)
                scope.track(aad_ka)

                out_root = ctypes.POINTER(CtaiMerkleVerifiedRootHandle)()
                status = lib.ctai_merkle_verify_header(
                    suite_u16,
                    ctypes.byref(c_policy),
                    vk_ptr,
                    vk_len,
                    hdr_ptr,
                    hdr_len,
                    aad_ptr,
                    aad_len,
                    ctypes.byref(out_root),
                )
                _check_status(lib, status)
                owned_root = out_root

            root = cls._from_handle(owned_root, lib, lib.ctai_merkle_verified_root_free)
            owned_root = None
            return root
        except BaseException:
            if owned_root:
                lib.ctai_merkle_verified_root_free(owned_root)
            raise

    def verify_item_proof(self, message: BufferLike, proof_wire: BufferLike) -> None:
        """Verify ``message`` against this authenticated Merkle root using ``proof_wire``."""
        with self._lock:
            if not self._handle:
                raise RuntimeError("VerifiedMerkleRoot is closed")
            with CArgScope() as scope:
                msg_ptr, msg_len, msg_ka = to_c_bytes(message, name="message")
                scope.track(msg_ka)
                proof_ptr, proof_len, proof_ka = to_c_bytes(proof_wire, name="proof_wire")
                scope.track(proof_ka)
                status = self._lib.ctai_merkle_verify_item_proof(
                    self._handle,
                    msg_ptr,
                    msg_len,
                    proof_ptr,
                    proof_len,
                )
                _check_status(self._lib, status)

    def __enter__(self) -> VerifiedMerkleRoot:
        return self


def session_initiate(
    responder_ek: BufferLike,
    *,
    suite_id: int = Suite.DEFAULT,
    policy: Optional[Policy] = None,
    aad: Optional[BufferLike] = b"",
) -> tuple[SessionPending, bytes]:
    """Initiate Flight 1 of a 1-RTT ``0x05 SessionChannel`` handshake."""
    return SessionChannel.initiate(responder_ek, suite_id=suite_id, policy=policy, aad=aad)


def session_accept_expanded(
    responder_key: ExpandedKemKey,
    client_hello: BufferLike,
    *,
    suite_id: Optional[int] = None,
    policy: Optional[Policy] = None,
    aad: Optional[BufferLike] = b"",
) -> tuple[SessionChannel, bytes]:
    """Accept Flight 1 of a ``0x05 SessionChannel`` handshake using a cached :class:`ExpandedKemKey`."""
    return SessionChannel.accept_expanded(
        responder_key,
        client_hello,
        suite_id=suite_id,
        policy=policy,
        aad=aad,
    )


def merkle_sign_batch_prepared(
    signer_key: PreparedSigKey,
    messages: Iterable[BufferLike],
    *,
    suite_id: Optional[int] = None,
    policy: Optional[Policy] = None,
    aad: Optional[BufferLike] = b"",
) -> MerkleBatch:
    """Sign a ``0x07 MerkleBatchSigned`` batch using a cached :class:`PreparedSigKey`."""
    return MerkleBatch.sign_prepared(
        signer_key,
        messages,
        suite_id=suite_id,
        policy=policy,
        aad=aad,
    )


def merkle_verify_header(
    sender_vk: BufferLike,
    header_wire: BufferLike,
    *,
    suite_id: int = Suite.DEFAULT,
    policy: Optional[Policy] = None,
    aad: Optional[BufferLike] = b"",
) -> VerifiedMerkleRoot:
    """Authenticate a ``0x07 MerkleBatchSigned`` header once and return :class:`VerifiedMerkleRoot`."""
    return VerifiedMerkleRoot.verify_header(
        sender_vk,
        header_wire,
        suite_id=suite_id,
        policy=policy,
        aad=aad,
    )


# ---------------------------------------------------------------------------
# Misuse-Resistant Application Layer (CTAI-CTX-v1, Authenticated Objects,
# Non-Repudiation Receipts, Atomic Streaming, Fault-Hardened Verification)
# ---------------------------------------------------------------------------

_ContextEntryInput = Union[
    Mapping[Any, Any],
    Iterable[tuple[Any, Any]],
]


def _coerce_ctx_bytes(value: Any, *, name: str) -> BufferLike:
    if isinstance(value, str):
        try:
            return value.encode("utf-8")
        except UnicodeEncodeError as exc:
            raise InvalidArgumentError(
                CTAI_ERR_INVALID_ARGUMENT,
                f"{name} contains invalid UTF-8 surrogate code points",
            ) from exc
    if isinstance(value, (bytes, bytearray, memoryview)):
        return value
    raise TypeError(
        f"{name} must be str, bytes, bytearray, or memoryview, got {type(value).__name__}"
    )


def _collect_context_pairs(entries: _ContextEntryInput) -> list[tuple[Any, Any]]:
    if isinstance(entries, (str, bytes, bytearray, memoryview)):
        raise TypeError(
            f"entries must be a mapping or iterable of (key, value) pairs, not {type(entries).__name__}"
        )
    if isinstance(entries, collections.abc.Mapping):
        pairs: list[tuple[Any, Any]] = []
        for k, v in entries.items():
            if len(pairs) >= _MAX_CTX_ENTRIES:
                raise PolicyViolationError(
                    CTAI_ERR_POLICY_VIOLATION,
                    f"entries count exceeds maximum ({_MAX_CTX_ENTRIES})",
                )
            pairs.append((k, v))
        return pairs

    if not isinstance(entries, collections.abc.Iterable):
        raise TypeError(
            f"entries must be a mapping or iterable of (key, value) pairs, got {type(entries).__name__}"
        )

    pairs = []
    for idx, item in enumerate(entries):
        if len(pairs) >= _MAX_CTX_ENTRIES:
            raise PolicyViolationError(
                CTAI_ERR_POLICY_VIOLATION,
                f"entries count exceeds maximum ({_MAX_CTX_ENTRIES})",
            )
        if isinstance(item, (str, bytes, bytearray, memoryview)) or not isinstance(
            item, collections.abc.Sequence
        ):
            raise TypeError(
                f"entries[{idx}] must be a (key, value) 2-tuple, got {type(item).__name__}"
            )
        if len(item) != 2:
            raise ValueError(f"entries[{idx}] must have length 2, got {len(item)}")
        pairs.append((item[0], item[1]))
    return pairs


def encode_canonical_context(
    entries: _ContextEntryInput,
    schema_kind: int = CTX_SCHEMA_STANDARD_OBJECT_V1,
    schema_version: int = 1,
) -> bytes:
    """Validate and encode application context entries into canonical ``CTAI-CTX-v1`` AAD."""
    lib = get_lib()
    kind_u16 = _validate_uint(schema_kind, bits=16, name="schema_kind")
    ver_u16 = _validate_uint(schema_version, bits=16, name="schema_version")
    pairs = _collect_context_pairs(entries)
    count = len(pairs)

    out_buf = CtaiBuffer()
    if count == 0:
        try:
            status = lib.ctai_context_encode_canonical(
                kind_u16,
                ver_u16,
                None,
                0,
                ctypes.byref(out_buf),
            )
            _check_status(lib, status)
            return buffer_to_bytes(out_buf)
        finally:
            lib.ctai_buffer_free(ctypes.byref(out_buf))

    with CArgScope() as scope:
        c_entries = (CtaiContextEntry * count)()
        for idx, (raw_key, raw_val) in enumerate(pairs):
            key_buf = _coerce_ctx_bytes(raw_key, name=f"entries[{idx}].key")
            val_buf = _coerce_ctx_bytes(raw_val, name=f"entries[{idx}].value")
            k_ptr, k_len, k_ka = to_c_bytes(
                key_buf,
                name=f"entries[{idx}].key",
                empty_as_non_null=True,
            )
            scope.track(k_ka)
            v_ptr, v_len, v_ka = to_c_bytes(
                val_buf,
                name=f"entries[{idx}].value",
                empty_as_non_null=True,
            )
            scope.track(v_ka)
            c_entries[idx].key = k_ptr
            c_entries[idx].key_len = k_len
            c_entries[idx].val = v_ptr
            c_entries[idx].val_len = v_len

        try:
            status = lib.ctai_context_encode_canonical(
                kind_u16,
                ver_u16,
                c_entries,
                count,
                ctypes.byref(out_buf),
            )
            _check_status(lib, status)
            return buffer_to_bytes(out_buf)
        finally:
            lib.ctai_buffer_free(ctypes.byref(out_buf))


class ExpectedContext:
    """Validated, order-independent ``CTAI-CTX-v1`` application context."""

    __slots__ = ("_schema_kind", "_schema_version", "_canonical_aad")

    def __init__(
        self,
        entries: _ContextEntryInput,
        schema_kind: int = CTX_SCHEMA_STANDARD_OBJECT_V1,
        schema_version: int = 1,
    ) -> None:
        kind_u16 = _validate_uint(schema_kind, bits=16, name="schema_kind")
        ver_u16 = _validate_uint(schema_version, bits=16, name="schema_version")
        self._canonical_aad: bytes = encode_canonical_context(
            entries,
            schema_kind=kind_u16,
            schema_version=ver_u16,
        )
        self._schema_kind: int = kind_u16
        self._schema_version: int = ver_u16

    @classmethod
    def standard_object_v1(cls, entries: _ContextEntryInput) -> ExpectedContext:
        """Build a validated standard enterprise object-storage ``CTAI-CTX-v1`` context."""
        return cls(entries, schema_kind=CTX_SCHEMA_STANDARD_OBJECT_V1, schema_version=1)

    @classmethod
    def standard_rpc_v1(cls, entries: _ContextEntryInput) -> ExpectedContext:
        """Build a validated standard enterprise RPC ``CTAI-CTX-v1`` context with expiry bounds."""
        return cls(entries, schema_kind=CTX_SCHEMA_STANDARD_RPC_V1, schema_version=1)

    @classmethod
    def custom(cls, entries: _ContextEntryInput, schema_version: int = 1) -> ExpectedContext:
        """Build a validated custom ``CTAI-CTX-v1`` context (``schema_version >= 1``)."""
        return cls(entries, schema_kind=CTX_SCHEMA_CUSTOM, schema_version=schema_version)

    @property
    def schema_kind(self) -> int:
        """Context schema kind constant (``CTX_SCHEMA_*``)."""
        return self._schema_kind

    @property
    def schema_version(self) -> int:
        """Context schema version bound into canonical AAD."""
        return self._schema_version

    def to_canonical_aad(self) -> bytes:
        """Return the deterministic canonical ``CTAI-CTX-v1`` binary TLV AAD bytes."""
        return self._canonical_aad

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, ExpectedContext):
            return NotImplemented
        return self._canonical_aad == other._canonical_aad

    def __hash__(self) -> int:
        return hash(self._canonical_aad)

    def __repr__(self) -> str:
        return (
            f"ExpectedContext(schema_kind={self._schema_kind}, "
            f"schema_version={self._schema_version}, aad_len={len(self._canonical_aad)})"
        )


def _resolve_expected_ctx(expected_ctx: Union[ExpectedContext, BufferLike]) -> BufferLike:
    if isinstance(expected_ctx, ExpectedContext):
        return expected_ctx.to_canonical_aad()
    if isinstance(expected_ctx, (bytes, bytearray, memoryview)):
        return expected_ctx
    raise TypeError(
        "expected_ctx must be ExpectedContext, bytes, bytearray, or memoryview, "
        f"got {type(expected_ctx).__name__}"
    )


def seal_authenticated_object_prepared(
    suite_id: int,
    recipient_ek: BufferLike,
    sender_prepared_key: PreparedSigKey,
    plaintext: BufferLike,
    expected_ctx: Union[ExpectedContext, BufferLike],
    policy: Optional[Policy] = None,
) -> bytes:
    """Seal a sender-authenticated ``0x01 SingleRecip`` object bound to canonical ``CTAI-CTX-v1`` AAD."""
    if not isinstance(sender_prepared_key, PreparedSigKey):
        raise TypeError(
            "sender_prepared_key must be a PreparedSigKey, "
            f"got {type(sender_prepared_key).__name__}"
        )
    lib = get_lib()
    suite_u16 = _validate_uint(suite_id, bits=16, name="suite_id")
    c_policy = _to_c_policy(policy)
    ctx_buf = _resolve_expected_ctx(expected_ctx)

    key_handle = sender_prepared_key._acquire_handle()
    try:
        with CArgScope() as scope:
            ek_ptr, ek_len, ek_ka = to_c_bytes(
                recipient_ek,
                name="recipient_ek",
                empty_as_non_null=True,
            )
            scope.track(ek_ka)
            pt_ptr, pt_len, pt_ka = to_c_bytes(plaintext, name="plaintext")
            scope.track(pt_ka)
            ctx_ptr, ctx_len, ctx_ka = to_c_bytes(
                ctx_buf,
                name="expected_ctx",
                empty_as_non_null=True,
            )
            scope.track(ctx_ka)

            out_buf = CtaiBuffer()
            try:
                status = lib.ctai_seal_authenticated_object_prepared(
                    suite_u16,
                    ctypes.byref(c_policy),
                    ek_ptr,
                    ek_len,
                    key_handle,
                    pt_ptr,
                    pt_len,
                    ctx_ptr,
                    ctx_len,
                    ctypes.byref(out_buf),
                )
                _check_status(lib, status)
                return buffer_to_bytes(out_buf)
            finally:
                lib.ctai_buffer_free(ctypes.byref(out_buf))
    finally:
        sender_prepared_key._release_handle()


def open_authenticated_object_expanded(
    suite_id: int,
    recipient_expanded_key: ExpandedKemKey,
    expected_sender_vk: BufferLike,
    envelope: BufferLike,
    expected_ctx: Union[ExpectedContext, BufferLike],
    policy: Optional[Policy] = None,
) -> bytes:
    """Open a sender-signed ``0x01 SingleRecip`` object against mandatory sender VK and ``CTAI-CTX-v1`` AAD."""
    if not isinstance(recipient_expanded_key, ExpandedKemKey):
        raise TypeError(
            "recipient_expanded_key must be an ExpandedKemKey, "
            f"got {type(recipient_expanded_key).__name__}"
        )
    lib = get_lib()
    suite_u16 = _validate_uint(suite_id, bits=16, name="suite_id")
    c_policy = _to_c_policy(policy)
    ctx_buf = _resolve_expected_ctx(expected_ctx)

    key_handle = recipient_expanded_key._acquire_handle()
    try:
        with CArgScope() as scope:
            vk_ptr, vk_len, vk_ka = to_c_bytes(
                expected_sender_vk,
                name="expected_sender_vk",
                empty_as_non_null=True,
            )
            scope.track(vk_ka)
            env_ptr, env_len, env_ka = to_c_bytes(envelope, name="envelope")
            scope.track(env_ka)
            ctx_ptr, ctx_len, ctx_ka = to_c_bytes(
                ctx_buf,
                name="expected_ctx",
                empty_as_non_null=True,
            )
            scope.track(ctx_ka)

            out_buf = CtaiBuffer()
            try:
                status = lib.ctai_open_authenticated_object_expanded(
                    suite_u16,
                    ctypes.byref(c_policy),
                    key_handle,
                    vk_ptr,
                    vk_len,
                    env_ptr,
                    env_len,
                    ctx_ptr,
                    ctx_len,
                    ctypes.byref(out_buf),
                )
                _check_status(lib, status)
                return buffer_to_bytes(out_buf)
            finally:
                lib.ctai_buffer_free(ctypes.byref(out_buf))
    finally:
        recipient_expanded_key._release_handle()


def open_authenticated_object_expanded_with_receipt(
    suite_id: int,
    recipient_expanded_key: ExpandedKemKey,
    expected_sender_vk: BufferLike,
    envelope: BufferLike,
    expected_ctx: Union[ExpectedContext, BufferLike],
    policy: Optional[Policy] = None,
) -> tuple[bytes, bytes]:
    """Open a sender-signed ``0x01 SingleRecip`` object and return ``(plaintext, receipt_bytes)``."""
    if not isinstance(recipient_expanded_key, ExpandedKemKey):
        raise TypeError(
            "recipient_expanded_key must be an ExpandedKemKey, "
            f"got {type(recipient_expanded_key).__name__}"
        )
    lib = get_lib()
    suite_u16 = _validate_uint(suite_id, bits=16, name="suite_id")
    c_policy = _to_c_policy(policy)
    ctx_buf = _resolve_expected_ctx(expected_ctx)

    key_handle = recipient_expanded_key._acquire_handle()
    try:
        with CArgScope() as scope:
            vk_ptr, vk_len, vk_ka = to_c_bytes(
                expected_sender_vk,
                name="expected_sender_vk",
                empty_as_non_null=True,
            )
            scope.track(vk_ka)
            env_ptr, env_len, env_ka = to_c_bytes(envelope, name="envelope")
            scope.track(env_ka)
            ctx_ptr, ctx_len, ctx_ka = to_c_bytes(
                ctx_buf,
                name="expected_ctx",
                empty_as_non_null=True,
            )
            scope.track(ctx_ka)

            out_pt = CtaiBuffer()
            out_receipt = CtaiBuffer()
            try:
                status = lib.ctai_open_authenticated_object_expanded_with_receipt(
                    suite_u16,
                    ctypes.byref(c_policy),
                    key_handle,
                    vk_ptr,
                    vk_len,
                    env_ptr,
                    env_len,
                    ctx_ptr,
                    ctx_len,
                    ctypes.byref(out_pt),
                    ctypes.byref(out_receipt),
                )
                _check_status(lib, status)
                return buffer_to_bytes(out_pt), buffer_to_bytes(out_receipt)
            finally:
                lib.ctai_buffer_free(ctypes.byref(out_pt))
                lib.ctai_buffer_free(ctypes.byref(out_receipt))
    finally:
        recipient_expanded_key._release_handle()


def verify_ste_receipt(
    suite_id: int,
    sender_vk: BufferLike,
    expected_recipient_ek: BufferLike,
    plaintext: BufferLike,
    expected_ctx: Union[ExpectedContext, BufferLike],
    receipt: BufferLike,
    policy: Optional[Policy] = None,
) -> None:
    """Verify a ``CTAI-RCPT-v1`` non-repudiation receipt bound to ``sender_vk`` and ``expected_recipient_ek``."""
    lib = get_lib()
    suite_u16 = _validate_uint(suite_id, bits=16, name="suite_id")
    c_policy = _to_c_policy(policy)
    ctx_buf = _resolve_expected_ctx(expected_ctx)

    with CArgScope() as scope:
        vk_ptr, vk_len, vk_ka = to_c_bytes(
            sender_vk,
            name="sender_vk",
            empty_as_non_null=True,
        )
        scope.track(vk_ka)
        recip_ek_ptr, recip_ek_len, recip_ek_ka = to_c_bytes(
            expected_recipient_ek,
            name="expected_recipient_ek",
            empty_as_non_null=True,
        )
        scope.track(recip_ek_ka)
        pt_ptr, pt_len, pt_ka = to_c_bytes(plaintext, name="plaintext")
        scope.track(pt_ka)
        ctx_ptr, ctx_len, ctx_ka = to_c_bytes(
            ctx_buf,
            name="expected_ctx",
            empty_as_non_null=True,
        )
        scope.track(ctx_ka)
        rcpt_ptr, rcpt_len, rcpt_ka = to_c_bytes(
            receipt,
            name="receipt",
            empty_as_non_null=True,
        )
        scope.track(rcpt_ka)

        status = lib.ctai_verify_ste_receipt(
            suite_u16,
            ctypes.byref(c_policy),
            vk_ptr,
            vk_len,
            recip_ek_ptr,
            recip_ek_len,
            pt_ptr,
            pt_len,
            ctx_ptr,
            ctx_len,
            rcpt_ptr,
            rcpt_len,
        )
        _check_status(lib, status)


def verify_signed_fault_hardened(
    suite_id: int,
    sender_vk: BufferLike,
    envelope: BufferLike,
    aad: Optional[Union[ExpectedContext, BufferLike]] = b"",
    policy: Optional[Policy] = None,
    detached_payload: Optional[BufferLike] = None,
) -> bytes:
    """Verify an attached or detached ``0x03 Signed`` envelope with double-checked fault hardening."""
    lib = get_lib()
    suite_u16 = _validate_uint(suite_id, bits=16, name="suite_id")
    c_policy = _to_c_policy(policy)
    resolved_aad: Optional[BufferLike] = (
        aad.to_canonical_aad() if isinstance(aad, ExpectedContext) else aad
    )

    with CArgScope() as scope:
        vk_ptr, vk_len, vk_ka = to_c_bytes(
            sender_vk,
            name="sender_vk",
            empty_as_non_null=True,
        )
        scope.track(vk_ka)
        env_ptr, env_len, env_ka = to_c_bytes(envelope, name="envelope")
        scope.track(env_ka)
        det_ptr, det_len, det_ka = to_c_bytes(
            detached_payload,
            name="detached_payload",
            allow_none=True,
            empty_as_non_null=True,
        )
        scope.track(det_ka)
        aad_ptr, aad_len, aad_ka = to_c_bytes(resolved_aad, name="aad", allow_none=True)
        scope.track(aad_ka)

        out_buf = CtaiBuffer()
        try:
            status = lib.ctai_verify_fault_hardened(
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


class AtomicStreamOpener(_OwnedHandle):
    """Atomic ``0x04 StreamChunk`` opener that releases zero plaintext until terminal commit."""

    @classmethod
    def open_expanded(
        cls,
        suite_id: int,
        recipient_expanded_key: ExpandedKemKey,
        expected_ctx: Union[ExpectedContext, BufferLike],
        policy: Optional[Policy] = None,
        max_output_bytes: int = 0,
    ) -> AtomicStreamOpener:
        """Initialize an :class:`AtomicStreamOpener` backed by a cached :class:`ExpandedKemKey`."""
        if not isinstance(recipient_expanded_key, ExpandedKemKey):
            raise TypeError(
                "recipient_expanded_key must be an ExpandedKemKey, "
                f"got {type(recipient_expanded_key).__name__}"
            )
        lib = get_lib()
        suite_u16 = _validate_uint(suite_id, bits=16, name="suite_id")
        max_bytes = _validate_uint(
            max_output_bytes,
            bits=ctypes.sizeof(ctypes.c_size_t) * 8,
            name="max_output_bytes",
        )
        c_policy = _to_c_policy(policy)
        ctx_buf = _resolve_expected_ctx(expected_ctx)

        owned_handle: Optional[Any] = None
        try:
            key_handle = recipient_expanded_key._acquire_handle()
            try:
                with CArgScope() as scope:
                    ctx_ptr, ctx_len, ctx_ka = to_c_bytes(
                        ctx_buf,
                        name="expected_ctx",
                        empty_as_non_null=True,
                    )
                    scope.track(ctx_ka)
                    out_handle = ctypes.POINTER(CtaiAtomicStreamOpenerHandle)()
                    status = lib.ctai_atomic_stream_opener_new_expanded(
                        suite_u16,
                        ctypes.byref(c_policy),
                        key_handle,
                        ctx_ptr,
                        ctx_len,
                        max_bytes,
                        ctypes.byref(out_handle),
                    )
                    _check_status(lib, status)
                    owned_handle = out_handle
            finally:
                recipient_expanded_key._release_handle()

            opener = cls._from_handle(
                owned_handle,
                lib,
                lib.ctai_atomic_stream_opener_free,
            )
            owned_handle = None
            return opener
        except BaseException:
            if owned_handle:
                lib.ctai_atomic_stream_opener_free(owned_handle)
            raise

    def push_chunk(self, chunk: BufferLike) -> bool:
        """Authenticate and stage the next stream chunk without revealing plaintext.

        Returns ``True`` if the terminal chunk was processed, ``False`` otherwise.
        """
        with self._lock:
            if not self._handle:
                raise StreamStateViolationError(
                    CTAI_ERR_STREAM_STATE_VIOLATION,
                    "atomic stream opener is closed",
                )
            with CArgScope() as scope:
                chunk_ptr, chunk_len, chunk_ka = to_c_bytes(chunk, name="chunk")
                scope.track(chunk_ka)
                out_is_final = ctypes.c_uint8(0)
                status = self._lib.ctai_atomic_stream_push_chunk(
                    self._handle,
                    chunk_ptr,
                    chunk_len,
                    ctypes.byref(out_is_final),
                )
                _check_status(self._lib, status)
                return bool(out_is_final.value)

    def finish_and_commit(self) -> bytes:
        """Verify terminal completion and atomically commit all staged plaintext bytes."""
        with self._lock:
            if not self._handle:
                raise StreamStateViolationError(
                    CTAI_ERR_STREAM_STATE_VIOLATION,
                    "atomic stream opener is closed",
                )
            out_buf = CtaiBuffer()
            try:
                status = self._lib.ctai_atomic_stream_finish_and_commit(
                    self._handle,
                    ctypes.byref(out_buf),
                )
                _check_status(self._lib, status)
                return buffer_to_bytes(out_buf)
            finally:
                self._lib.ctai_buffer_free(ctypes.byref(out_buf))

    def __enter__(self) -> AtomicStreamOpener:
        return self


class ProductionV1Client:
    """Production-first ``ctqc.prod.v1`` client pinned to a ``PRODUCTION_V1_*`` policy preset.

    Defaults to :meth:`Policy.production_v1_sovereign` (``min_key_epoch=1``) and rejects any
    non-``PRODUCTION_V1_*`` policy preset immediately with :class:`PolicyViolationError`.
    """

    def __init__(
        self,
        policy: Optional[Policy] = None,
        *,
        default_suite: Optional[Union[Suite, int]] = None,
    ) -> None:
        resolved_policy = (
            Policy.production_v1_sovereign(min_key_epoch=1) if policy is None else policy
        )
        if not isinstance(resolved_policy, Policy):
            raise TypeError(f"policy must be a Policy, got {type(resolved_policy).__name__}")
        if (
            isinstance(resolved_policy.preset, bool)
            or resolved_policy.preset not in PRODUCTION_V1_PRESETS
        ):
            raise PolicyViolationError(
                CTAI_ERR_POLICY_VIOLATION,
                "ProductionV1Client requires a PolicyPreset.PRODUCTION_V1_* preset, "
                f"got {resolved_policy.preset!r}",
            )
        self._policy: Policy = resolved_policy
        if default_suite is not None:
            self._default_suite: Union[Suite, int] = _coerce_suite(
                _validate_uint(default_suite, bits=16, name="default_suite")
            )
        elif resolved_policy.preset == PolicyPreset.PRODUCTION_V1_COMPACT:
            self._default_suite = Suite.INTEROP_XWING
        else:
            self._default_suite = Suite.SOVEREIGN_MAX_FRODO

    @property
    def policy(self) -> Policy:
        """Return the pinned ``ctqc.prod.v1`` :class:`Policy`."""
        return self._policy

    @property
    def default_suite(self) -> Union[Suite, int]:
        """Return the default cryptographic suite for this client."""
        return self._default_suite

    def _effective_policy(self, require_sender_signature: Optional[bool] = None) -> Policy:
        if require_sender_signature is None:
            return self._policy
        if not isinstance(require_sender_signature, bool):
            raise TypeError(
                "require_sender_signature must be a bool, "
                f"got {type(require_sender_signature).__name__}"
            )
        return Policy(
            preset=self._policy.preset,
            min_key_epoch=self._policy.min_key_epoch,
            require_sender_signature=require_sender_signature,
        )

    def _default_epoch(self, key_epoch: Optional[int]) -> int:
        if key_epoch is not None:
            return key_epoch
        return max(1, int(self._policy.min_key_epoch))

    def kem_keygen(
        self,
        suite: Optional[int] = None,
        key_epoch: Optional[int] = None,
    ) -> KemKeypair:
        """Generate a KEM keypair defaulting to this client's suite and minimum epoch."""
        return kem_keygen(
            suite=self._default_suite if suite is None else suite,
            key_epoch=self._default_epoch(key_epoch),
        )

    def sig_keygen(
        self,
        suite: Optional[int] = None,
        key_epoch: Optional[int] = None,
    ) -> SigKeypair:
        """Generate a signing keypair defaulting to this client's suite and minimum epoch."""
        return sig_keygen(
            suite=self._default_suite if suite is None else suite,
            key_epoch=self._default_epoch(key_epoch),
        )

    def seal_authenticated_object(
        self,
        recipient_ek: BufferLike,
        sender_prepared_key: PreparedSigKey,
        plaintext: BufferLike,
        expected_ctx: Union[ExpectedContext, BufferLike],
        *,
        suite_id: Optional[int] = None,
    ) -> bytes:
        """Seal a sender-authenticated ``0x01`` object under this client's pinned policy."""
        resolved_suite = (
            suite_id
            if suite_id is not None
            else (
                int(sender_prepared_key.suite_id)
                if isinstance(sender_prepared_key, PreparedSigKey)
                else int(self._default_suite)
            )
        )
        return seal_authenticated_object_prepared(
            resolved_suite,
            recipient_ek,
            sender_prepared_key,
            plaintext,
            expected_ctx,
            policy=self._policy,
        )

    def open_authenticated_object(
        self,
        recipient_expanded_key: ExpandedKemKey,
        expected_sender_vk: BufferLike,
        envelope: BufferLike,
        expected_ctx: Union[ExpectedContext, BufferLike],
        *,
        suite_id: Optional[int] = None,
    ) -> bytes:
        """Open a sender-authenticated ``0x01`` object under this client's pinned policy."""
        resolved_suite = (
            suite_id
            if suite_id is not None
            else (
                int(recipient_expanded_key.suite_id)
                if isinstance(recipient_expanded_key, ExpandedKemKey)
                else int(self._default_suite)
            )
        )
        return open_authenticated_object_expanded(
            resolved_suite,
            recipient_expanded_key,
            expected_sender_vk,
            envelope,
            expected_ctx,
            policy=self._policy,
        )

    def open_authenticated_object_with_receipt(
        self,
        recipient_expanded_key: ExpandedKemKey,
        expected_sender_vk: BufferLike,
        envelope: BufferLike,
        expected_ctx: Union[ExpectedContext, BufferLike],
        *,
        suite_id: Optional[int] = None,
    ) -> tuple[bytes, bytes]:
        """Open a sender-authenticated ``0x01`` object and extract its ``CTAI-RCPT-v1`` receipt."""
        resolved_suite = (
            suite_id
            if suite_id is not None
            else (
                int(recipient_expanded_key.suite_id)
                if isinstance(recipient_expanded_key, ExpandedKemKey)
                else int(self._default_suite)
            )
        )
        return open_authenticated_object_expanded_with_receipt(
            resolved_suite,
            recipient_expanded_key,
            expected_sender_vk,
            envelope,
            expected_ctx,
            policy=self._policy,
        )

    def verify_ste_receipt(
        self,
        sender_vk: BufferLike,
        expected_recipient_ek: BufferLike,
        plaintext: BufferLike,
        expected_ctx: Union[ExpectedContext, BufferLike],
        receipt: BufferLike,
        *,
        suite_id: Optional[int] = None,
    ) -> None:
        """Verify a third-party ``CTAI-RCPT-v1`` receipt under this client's pinned policy."""
        return verify_ste_receipt(
            int(self._default_suite) if suite_id is None else suite_id,
            sender_vk,
            expected_recipient_ek,
            plaintext,
            expected_ctx,
            receipt,
            policy=self._policy,
        )

    def seal(
        self,
        recipient_ek: BufferLike,
        plaintext: BufferLike,
        aad: Optional[BufferLike] = b"",
        *,
        suite: Optional[int] = None,
        sender_sk_seed: Optional[BufferLike] = None,
        sender_epoch: Optional[int] = None,
        require_sender_signature: Optional[bool] = None,
    ) -> bytes:
        """Seal a ``0x01 SingleRecip`` envelope under this client's pinned ``ctqc.prod.v1`` policy."""
        return seal(
            recipient_ek,
            plaintext,
            aad=aad,
            suite=self._default_suite if suite is None else suite,
            policy=self._effective_policy(require_sender_signature),
            sender_sk_seed=sender_sk_seed,
            sender_epoch=self._default_epoch(sender_epoch),
        )

    def open_envelope(
        self,
        recipient_sk_seed: BufferLike,
        envelope: BufferLike,
        aad: Optional[BufferLike] = b"",
        *,
        recipient_epoch: Optional[int] = None,
        suite: Optional[int] = None,
        expected_sender_vk: Optional[BufferLike] = None,
        require_sender_signature: Optional[bool] = None,
    ) -> bytes:
        """Open a ``0x01 SingleRecip`` envelope under this client's pinned ``ctqc.prod.v1`` policy."""
        return open_envelope(
            recipient_sk_seed,
            envelope,
            aad=aad,
            recipient_epoch=self._default_epoch(recipient_epoch),
            suite=self._default_suite if suite is None else suite,
            policy=self._effective_policy(require_sender_signature),
            expected_sender_vk=expected_sender_vk,
        )

    def sign(
        self,
        sender_sk_seed: BufferLike,
        message: BufferLike,
        aad: Optional[BufferLike] = b"",
        *,
        detached: bool = False,
        sender_epoch: Optional[int] = None,
        suite: Optional[int] = None,
    ) -> bytes:
        """Create a ``0x03 Signed`` envelope under this client's pinned ``ctqc.prod.v1`` policy."""
        return sign(
            sender_sk_seed,
            message,
            aad=aad,
            detached=detached,
            sender_epoch=self._default_epoch(sender_epoch),
            suite=self._default_suite if suite is None else suite,
            policy=self._policy,
        )

    def verify(
        self,
        sender_vk: BufferLike,
        envelope: BufferLike,
        *,
        detached_msg: Optional[BufferLike] = None,
        aad: Optional[BufferLike] = b"",
        suite: Optional[int] = None,
    ) -> bytes:
        """Verify an attached or detached ``0x03 Signed`` envelope under this client's pinned policy."""
        return verify(
            sender_vk,
            envelope,
            detached_msg=detached_msg,
            aad=aad,
            suite=self._default_suite if suite is None else suite,
            policy=self._policy,
        )

    def verify_signed_fault_hardened(
        self,
        sender_vk: BufferLike,
        envelope: BufferLike,
        aad: Optional[Union[ExpectedContext, BufferLike]] = b"",
        *,
        detached_payload: Optional[BufferLike] = None,
        suite_id: Optional[int] = None,
    ) -> bytes:
        """Fault-hardened verify of a ``0x03 Signed`` envelope under this client's pinned policy."""
        return verify_signed_fault_hardened(
            int(self._default_suite) if suite_id is None else suite_id,
            sender_vk,
            envelope,
            aad=aad,
            policy=self._policy,
            detached_payload=detached_payload,
        )

    def open_atomic_stream_expanded(
        self,
        recipient_expanded_key: ExpandedKemKey,
        expected_ctx: Union[ExpectedContext, BufferLike],
        *,
        suite_id: Optional[int] = None,
        max_output_bytes: int = 0,
    ) -> AtomicStreamOpener:
        """Initialize an :class:`AtomicStreamOpener` under this client's pinned policy."""
        resolved_suite = (
            suite_id
            if suite_id is not None
            else (
                int(recipient_expanded_key.suite_id)
                if isinstance(recipient_expanded_key, ExpandedKemKey)
                else int(self._default_suite)
            )
        )
        return AtomicStreamOpener.open_expanded(
            resolved_suite,
            recipient_expanded_key,
            expected_ctx,
            policy=self._policy,
            max_output_bytes=max_output_bytes,
        )


__all__ = [
    "AtomicStreamOpener",
    "AuthenticationFailedError",
    "BufferTooSmallError",
    "CTX_SCHEMA_CUSTOM",
    "CTX_SCHEMA_STANDARD_OBJECT_V1",
    "CTX_SCHEMA_STANDARD_RPC_V1",
    "CtaiError",
    "DEFAULT_ATOMIC_STREAM_MAX_BYTES",
    "EntropyFailureError",
    "EnvelopeType",
    "ExpandedKemKey",
    "ExpectedContext",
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
    "MAX_MERKLE_AGGREGATE_BYTES",
    "MAX_MERKLE_BATCH_LEAVES",
    "MalformedHeaderError",
    "MerkleBatch",
    "NullPointerError",
    "POLICY_PRODUCTION_V1_ANY",
    "POLICY_PRODUCTION_V1_COMPACT",
    "POLICY_PRODUCTION_V1_SOVEREIGN",
    "PRODUCTION_V1_PRESETS",
    "Policy",
    "PolicyPreset",
    "PolicyViolationError",
    "PreparedSigKey",
    "ProductionV1Client",
    "RecipientMode",
    "SEED_BYTES",
    "SESSION_KEY_PHASE_MAX",
    "SESSION_KEY_PHASE_MIN",
    "STANDARD_OBJECT_V1_KEYS",
    "STANDARD_RPC_V1_KEYS",
    "SessionChannel",
    "SessionInfo",
    "SessionPending",
    "SessionPendingRekey",
    "SigKeypair",
    "StatusCode",
    "StreamOpener",
    "StreamSealer",
    "StreamStateViolationError",
    "Suite",
    "VerifiedMerkleRoot",
    "encode_canonical_context",
    "expand_kem_key",
    "inspect_header",
    "kem_keygen",
    "merkle_sign_batch_prepared",
    "merkle_verify_header",
    "multi_open",
    "multi_open_expanded",
    "multi_seal",
    "multi_seal_prepared",
    "open_authenticated_object_expanded",
    "open_authenticated_object_expanded_with_receipt",
    "open_batch_expanded",
    "open_envelope",
    "open_expanded",
    "prepare_sig_key",
    "seal",
    "seal_authenticated_object_prepared",
    "seal_prepared",
    "session_accept_expanded",
    "session_initiate",
    "sig_keygen",
    "sign",
    "sign_prepared",
    "status_message",
    "verify",
    "verify_batch",
    "verify_signed_fault_hardened",
    "verify_ste_receipt",
    "version",
]
