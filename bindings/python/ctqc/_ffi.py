"""Low-level ctypes bindings and cross-platform library loader for ``ctai-ffi``.

Every constant, struct layout, function signature, status code, and memory-free
contract in this module matches ``bindings/c/ctai.h`` 1-to-1.
"""

from __future__ import annotations

import ctypes
import ctypes.util
import itertools
import os
import struct
import sys
import threading
from pathlib import Path
from typing import Any, Optional, Tuple, Union

# ---------------------------------------------------------------------------
# Suite Identifiers (CTAI-PQ-ENV v1)
# ---------------------------------------------------------------------------

CTAI_SUITE_SOVEREIGN_MAX_HQC: int = 0x0101
CTAI_SUITE_SOVEREIGN_MAX_FRODO: int = 0x0102
CTAI_SUITE_SOVEREIGN_BALANCED: int = 0x0103
CTAI_SUITE_SOVEREIGN_TURBO_MRAE: int = 0x0112
CTAI_SUITE_SOVEREIGN_TURBO_SW_MRAE: int = 0x0113
CTAI_SUITE_SOVEREIGN_STREAM_AEGIS: int = 0x0114
CTAI_SUITE_INTEROP_XWING: int = 0x0201
CTAI_SUITE_CNSA2_STRICT: int = 0x0301
CTAI_SUITE_DEFAULT: int = CTAI_SUITE_SOVEREIGN_MAX_FRODO

# ---------------------------------------------------------------------------
# Policy Presets
# ---------------------------------------------------------------------------

CTAI_POLICY_SOVEREIGN_MAX: int = 0
CTAI_POLICY_SOVEREIGN_MAX_NON_LATTICE: int = 1
CTAI_POLICY_INTEROP_XWING: int = 2
CTAI_POLICY_CNSA2_STRICT_OPT_IN: int = 3
CTAI_POLICY_SOVEREIGN_BALANCED_NON_MRAE: int = 4
CTAI_POLICY_SOVEREIGN_STREAM_HFT: int = 5
CTAI_POLICY_PRODUCTION_V1_SOVEREIGN: int = 6
CTAI_POLICY_PRODUCTION_V1_COMPACT: int = 7
CTAI_POLICY_PRODUCTION_V1_ANY: int = 8

# ---------------------------------------------------------------------------
# Multi-Recipient Modes, Envelope Types & Flags
# ---------------------------------------------------------------------------

CTAI_RECIPIENT_ROUTING_HINT: int = 0
CTAI_RECIPIENT_ANONYMOUS: int = 1

CTAI_ENV_SINGLE_RECIP: int = 0x01
CTAI_ENV_MULTI_RECIP: int = 0x02
CTAI_ENV_SIGNED: int = 0x03
CTAI_ENV_STREAM_CHUNK: int = 0x04
CTAI_ENV_SESSION_CHANNEL: int = 0x05
CTAI_ENV_MERKLE_BATCH_SIGNED: int = 0x07
CTAI_ENV_SEEKABLE_ARCHIVE: int = 0x08

CTAI_FLAG_ATTACHED_SIG: int = 0x0004
CTAI_FLAG_DETACHED_SIG: int = 0x0001

CTAI_SEED_BYTES: int = 64
CTAI_SESSION_KEY_PHASE_MIN: int = 64
CTAI_SESSION_KEY_PHASE_MAX: int = 1_048_576
CTAI_MAX_MERKLE_BATCH_LEAVES: int = 65_536
CTAI_MAX_MERKLE_AGGREGATE_BYTES: int = 256 * 1024 * 1024
CTAI_CTX_SCHEMA_CUSTOM: int = 0
CTAI_CTX_SCHEMA_STANDARD_OBJECT_V1: int = 1
CTAI_CTX_SCHEMA_STANDARD_RPC_V1: int = 2
CTAI_DEFAULT_ATOMIC_STREAM_MAX_BYTES: int = 64 * 1024 * 1024

# ---------------------------------------------------------------------------
# Status Codes (1-to-1 with bindings/c/ctai.h and Rust CtaiError)
# ---------------------------------------------------------------------------

CTAI_OK: int = 0
CTAI_ERR_AUTHENTICATION_FAILED: int = -1
CTAI_ERR_POLICY_VIOLATION: int = -2
CTAI_ERR_KEY_EPOCH_EXPIRED: int = -3
CTAI_ERR_MALFORMED_HEADER: int = -4
CTAI_ERR_INVALID_KEY_LENGTH: int = -5
CTAI_ERR_STREAM_STATE_VIOLATION: int = -6
CTAI_ERR_ENTROPY_FAILURE: int = -7
CTAI_ERR_FAULT_DETECTED: int = -8
CTAI_ERR_NULL_POINTER: int = -9
CTAI_ERR_INVALID_ARGUMENT: int = -10
CTAI_ERR_INTERNAL_PANIC: int = -11
CTAI_ERR_BUFFER_TOO_SMALL: int = -12

# ---------------------------------------------------------------------------
# ABI Data Types
# ---------------------------------------------------------------------------


class CtaiBuffer(ctypes.Structure):
    """Heap-owned byte buffer allocated by Rust. Must be freed via ``ctai_buffer_free``."""

    _fields_ = [
        ("ptr", ctypes.POINTER(ctypes.c_uint8)),
        ("len", ctypes.c_size_t),
        ("cap", ctypes.c_size_t),
    ]


class CtaiByteSlice(ctypes.Structure):
    """Non-owning read-only byte slice passed into FFI calls."""

    _fields_ = [
        ("ptr", ctypes.POINTER(ctypes.c_uint8)),
        ("len", ctypes.c_size_t),
    ]


class CtaiContextEntry(ctypes.Structure):
    """Non-owning read-only ``CTAI-CTX-v1`` context key/value entry."""

    _fields_ = [
        ("key", ctypes.POINTER(ctypes.c_uint8)),
        ("key_len", ctypes.c_size_t),
        ("val", ctypes.POINTER(ctypes.c_uint8)),
        ("val_len", ctypes.c_size_t),
    ]


class CtaiPolicy(ctypes.Structure):
    """Symmetric minimum security policy enforced on both seal and open."""

    _fields_ = [
        ("preset", ctypes.c_uint32),
        ("min_key_epoch", ctypes.c_uint32),
        ("require_sender_signature", ctypes.c_uint8),
        ("_reserved", ctypes.c_uint8 * 3),
    ]


class CtaiHeaderInfo(ctypes.Structure):
    """Parsed cleartext header metadata from ``ctai_inspect_header``."""

    _fields_ = [
        ("suite_id", ctypes.c_uint16),
        ("envelope_type", ctypes.c_uint8),
        ("_pad0", ctypes.c_uint8),
        ("flags", ctypes.c_uint16),
        ("_pad1", ctypes.c_uint16),
        ("key_epoch", ctypes.c_uint32),
    ]


class CtaiStreamSealerHandle(ctypes.Structure):
    """Opaque handle type for ``CtaiStreamSealer``."""


class CtaiStreamOpenerHandle(ctypes.Structure):
    """Opaque handle type for ``CtaiStreamOpener``."""


class CtaiExpandedKemKeyHandle(ctypes.Structure):
    """Opaque handle type for ``CtaiExpandedKemKey``."""


class CtaiPreparedSigKeyHandle(ctypes.Structure):
    """Opaque handle type for ``CtaiPreparedSigKey``."""


class CtaiSessionPendingHandle(ctypes.Structure):
    """Opaque handle type for ``CtaiSessionPending``."""


class CtaiSessionChannelHandle(ctypes.Structure):
    """Opaque handle type for ``CtaiSessionChannel``."""


class CtaiSessionPendingRekeyHandle(ctypes.Structure):
    """Opaque handle type for ``CtaiSessionPendingRekey``."""


class CtaiMerkleBatchHandle(ctypes.Structure):
    """Opaque handle type for ``CtaiMerkleBatch``."""


class CtaiMerkleVerifiedRootHandle(ctypes.Structure):
    """Opaque handle type for ``CtaiMerkleVerifiedRoot``."""


class CtaiAtomicStreamOpenerHandle(ctypes.Structure):
    """Opaque handle type for ``CtaiAtomicStreamOpener``."""


# Non-null 1-byte sentinel used solely with ``len == 0`` for ``*_opt`` and required-key
# empty slice parameters when distinguishing ``Some(&[])`` from ``None`` / C ``NULL``.
_EMPTY_SENTINEL = (ctypes.c_uint8 * 1)(0)
EMPTY_SENTINEL_PTR = ctypes.cast(_EMPTY_SENTINEL, ctypes.POINTER(ctypes.c_uint8))

# Non-null 1-element slice sentinel used solely with ``recipient_count == 0`` in ``ctai_multi_seal``.
_EMPTY_SLICE_SENTINEL = (CtaiByteSlice * 1)()
EMPTY_SLICE_SENTINEL_PTR = ctypes.cast(_EMPTY_SLICE_SENTINEL, ctypes.POINTER(CtaiByteSlice))

BufferLike = Union[bytes, bytearray, memoryview]
WritableBufferLike = Union[bytearray, memoryview]


class _WipeableCBuffer:
    """Dedicated per-call ctypes byte array wiped via ``ctypes.memset`` on exit."""

    __slots__ = ("buf", "length", "_wiped")

    def __init__(self, buf: Any, length: int) -> None:
        self.buf = buf
        self.length = length
        self._wiped = False

    def wipe(self) -> None:
        if not self._wiped and self.length > 0:
            ctypes.memset(ctypes.addressof(self.buf), 0, self.length)
            self._wiped = True

    def __del__(self) -> None:
        try:
            self.wipe()
        except Exception:
            pass


class CArgScope:
    """Tracks per-call C argument keepalives and wipes temporary mutable copies on exit."""

    __slots__ = ("_keepalives",)

    def __init__(self) -> None:
        self._keepalives: list[Any] = []

    def track(self, keepalive: Any) -> Any:
        if keepalive is not None:
            self._keepalives.append(keepalive)
        return keepalive

    def __enter__(self) -> CArgScope:
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        for item in self._keepalives:
            if isinstance(item, _WipeableCBuffer):
                item.wipe()
        self._keepalives.clear()


def _copy_noncontiguous_memoryview(view: memoryview) -> Any:
    length = view.nbytes
    buf = (ctypes.c_uint8 * length)()
    try:
        if view.ndim == 1 and view.format == "B":
            dst = memoryview(buf).cast("B")
            try:
                dst[:] = view
            finally:
                dst.release()
            return buf

        fmt = view.format
        itemsize = view.itemsize
        pos = 0
        for coords in itertools.product(*(range(s) for s in view.shape)):
            struct.pack_into(fmt, buf, pos, view[coords])
            pos += itemsize
        return buf
    except BaseException:
        if length > 0:
            ctypes.memset(ctypes.addressof(buf), 0, length)
        raise

_LIB_LOCK = threading.Lock()
_CACHED_LIB: Optional[ctypes.CDLL] = None


def _platform_lib_filename() -> str:
    if sys.platform == "win32":
        return "ctai_ffi.dll"
    if sys.platform == "darwin":
        return "libctai_ffi.dylib"
    return "libctai_ffi.so"


def _repo_root_from_package() -> Optional[Path]:
    resolved = Path(__file__).resolve()
    # Expected layout: <repo_root>/bindings/python/ctqc/_ffi.py
    if len(resolved.parents) > 3:
        candidate = resolved.parents[3]
        if (candidate / "Cargo.toml").is_file() or (candidate / "target").is_dir():
            return candidate
    return None


def _configure_signatures(lib: ctypes.CDLL) -> ctypes.CDLL:
    u8_ptr = ctypes.POINTER(ctypes.c_uint8)
    u16_ptr = ctypes.POINTER(ctypes.c_uint16)
    u32_ptr = ctypes.POINTER(ctypes.c_uint32)
    u64_ptr = ctypes.POINTER(ctypes.c_uint64)
    size_t_ptr = ctypes.POINTER(ctypes.c_size_t)
    i32_ptr = ctypes.POINTER(ctypes.c_int32)
    buf_ptr = ctypes.POINTER(CtaiBuffer)
    slice_ptr = ctypes.POINTER(CtaiByteSlice)
    ctx_entry_ptr = ctypes.POINTER(CtaiContextEntry)
    policy_ptr = ctypes.POINTER(CtaiPolicy)
    header_ptr = ctypes.POINTER(CtaiHeaderInfo)
    sealer_ptr = ctypes.POINTER(CtaiStreamSealerHandle)
    sealer_ptr_ptr = ctypes.POINTER(sealer_ptr)
    opener_ptr = ctypes.POINTER(CtaiStreamOpenerHandle)
    opener_ptr_ptr = ctypes.POINTER(opener_ptr)
    expanded_kem_ptr = ctypes.POINTER(CtaiExpandedKemKeyHandle)
    expanded_kem_ptr_ptr = ctypes.POINTER(expanded_kem_ptr)
    prepared_sig_ptr = ctypes.POINTER(CtaiPreparedSigKeyHandle)
    prepared_sig_ptr_ptr = ctypes.POINTER(prepared_sig_ptr)
    session_pending_ptr = ctypes.POINTER(CtaiSessionPendingHandle)
    session_pending_ptr_ptr = ctypes.POINTER(session_pending_ptr)
    session_channel_ptr = ctypes.POINTER(CtaiSessionChannelHandle)
    session_channel_ptr_ptr = ctypes.POINTER(session_channel_ptr)
    session_pending_rekey_ptr = ctypes.POINTER(CtaiSessionPendingRekeyHandle)
    session_pending_rekey_ptr_ptr = ctypes.POINTER(session_pending_rekey_ptr)
    merkle_batch_ptr = ctypes.POINTER(CtaiMerkleBatchHandle)
    merkle_batch_ptr_ptr = ctypes.POINTER(merkle_batch_ptr)
    merkle_verified_root_ptr = ctypes.POINTER(CtaiMerkleVerifiedRootHandle)
    merkle_verified_root_ptr_ptr = ctypes.POINTER(merkle_verified_root_ptr)
    atomic_opener_ptr = ctypes.POINTER(CtaiAtomicStreamOpenerHandle)
    atomic_opener_ptr_ptr = ctypes.POINTER(atomic_opener_ptr)

    # Metadata & Memory Lifecycle
    lib.ctai_version.argtypes = []
    lib.ctai_version.restype = ctypes.c_char_p

    lib.ctai_status_message.argtypes = [ctypes.c_int32]
    lib.ctai_status_message.restype = ctypes.c_char_p

    lib.ctai_buffer_free.argtypes = [buf_ptr]
    lib.ctai_buffer_free.restype = None

    # Key Generation
    lib.ctai_kem_keygen.argtypes = [ctypes.c_uint16, ctypes.c_uint32, u8_ptr, buf_ptr]
    lib.ctai_kem_keygen.restype = ctypes.c_int32

    lib.ctai_sig_keygen.argtypes = [ctypes.c_uint16, ctypes.c_uint32, u8_ptr, buf_ptr]
    lib.ctai_sig_keygen.restype = ctypes.c_int32

    # 0x01 Single-Recipient Sealed Envelope
    lib.ctai_seal.argtypes = [
        ctypes.c_uint16,
        policy_ptr,
        u8_ptr,
        ctypes.c_size_t,
        u8_ptr,
        ctypes.c_uint32,
        u8_ptr,
        ctypes.c_size_t,
        u8_ptr,
        ctypes.c_size_t,
        buf_ptr,
    ]
    lib.ctai_seal.restype = ctypes.c_int32

    lib.ctai_open.argtypes = [
        ctypes.c_uint16,
        policy_ptr,
        u8_ptr,
        ctypes.c_uint32,
        u8_ptr,
        ctypes.c_size_t,
        u8_ptr,
        ctypes.c_size_t,
        u8_ptr,
        ctypes.c_size_t,
        buf_ptr,
    ]
    lib.ctai_open.restype = ctypes.c_int32

    # 0x02 Multi-Recipient Broadcast Envelope
    lib.ctai_multi_seal.argtypes = [
        ctypes.c_uint16,
        policy_ptr,
        slice_ptr,
        ctypes.c_size_t,
        ctypes.c_uint32,
        u8_ptr,
        ctypes.c_uint32,
        u8_ptr,
        ctypes.c_size_t,
        u8_ptr,
        ctypes.c_size_t,
        buf_ptr,
    ]
    lib.ctai_multi_seal.restype = ctypes.c_int32

    lib.ctai_multi_open.argtypes = [
        ctypes.c_uint16,
        policy_ptr,
        u8_ptr,
        ctypes.c_uint32,
        u8_ptr,
        ctypes.c_size_t,
        u8_ptr,
        ctypes.c_size_t,
        u8_ptr,
        ctypes.c_size_t,
        buf_ptr,
    ]
    lib.ctai_multi_open.restype = ctypes.c_int32

    # 0x03 Standalone Signed Envelope
    lib.ctai_sign.argtypes = [
        ctypes.c_uint16,
        policy_ptr,
        u8_ptr,
        ctypes.c_uint32,
        u8_ptr,
        ctypes.c_size_t,
        u8_ptr,
        ctypes.c_size_t,
        ctypes.c_uint8,
        buf_ptr,
    ]
    lib.ctai_sign.restype = ctypes.c_int32

    lib.ctai_verify.argtypes = [
        ctypes.c_uint16,
        policy_ptr,
        u8_ptr,
        ctypes.c_size_t,
        u8_ptr,
        ctypes.c_size_t,
        u8_ptr,
        ctypes.c_size_t,
        u8_ptr,
        ctypes.c_size_t,
        buf_ptr,
    ]
    lib.ctai_verify.restype = ctypes.c_int32

    # 0x04 Stateful Streaming AEAD
    lib.ctai_stream_sealer_new.argtypes = [
        ctypes.c_uint16,
        policy_ptr,
        u8_ptr,
        ctypes.c_size_t,
        u8_ptr,
        ctypes.c_size_t,
        sealer_ptr_ptr,
    ]
    lib.ctai_stream_sealer_new.restype = ctypes.c_int32

    lib.ctai_stream_sealer_seal_chunk.argtypes = [
        sealer_ptr,
        u8_ptr,
        ctypes.c_size_t,
        ctypes.c_uint8,
        buf_ptr,
    ]
    lib.ctai_stream_sealer_seal_chunk.restype = ctypes.c_int32

    lib.ctai_stream_sealer_free.argtypes = [sealer_ptr]
    lib.ctai_stream_sealer_free.restype = None

    lib.ctai_stream_opener_new.argtypes = [
        ctypes.c_uint16,
        policy_ptr,
        u8_ptr,
        ctypes.c_uint32,
        u8_ptr,
        ctypes.c_size_t,
        opener_ptr_ptr,
    ]
    lib.ctai_stream_opener_new.restype = ctypes.c_int32

    lib.ctai_stream_opener_open_chunk.argtypes = [
        opener_ptr,
        u8_ptr,
        ctypes.c_size_t,
        buf_ptr,
    ]
    lib.ctai_stream_opener_open_chunk.restype = ctypes.c_int32

    lib.ctai_stream_opener_finish.argtypes = [opener_ptr]
    lib.ctai_stream_opener_finish.restype = ctypes.c_int32

    lib.ctai_stream_opener_free.argtypes = [opener_ptr]
    lib.ctai_stream_opener_free.restype = None

    # Header Inspection
    lib.ctai_inspect_header.argtypes = [u8_ptr, ctypes.c_size_t, header_ptr]
    lib.ctai_inspect_header.restype = ctypes.c_int32

    # Cached Key Handles, Caller-Buffer Streaming & Batch FFI
    lib.ctai_kem_key_expand.argtypes = [
        ctypes.c_uint16,
        u8_ptr,
        ctypes.c_uint32,
        expanded_kem_ptr_ptr,
    ]
    lib.ctai_kem_key_expand.restype = ctypes.c_int32

    lib.ctai_kem_key_expand_cached_matrix_a.argtypes = [
        ctypes.c_uint16,
        u8_ptr,
        ctypes.c_uint32,
        expanded_kem_ptr_ptr,
    ]
    lib.ctai_kem_key_expand_cached_matrix_a.restype = ctypes.c_int32

    lib.ctai_kem_key_free.argtypes = [expanded_kem_ptr]
    lib.ctai_kem_key_free.restype = None

    lib.ctai_sig_key_prepare.argtypes = [
        ctypes.c_uint16,
        u8_ptr,
        ctypes.c_uint32,
        prepared_sig_ptr_ptr,
    ]
    lib.ctai_sig_key_prepare.restype = ctypes.c_int32

    lib.ctai_sig_key_free.argtypes = [prepared_sig_ptr]
    lib.ctai_sig_key_free.restype = None

    lib.ctai_open_expanded.argtypes = [
        expanded_kem_ptr,
        policy_ptr,
        u8_ptr,
        ctypes.c_size_t,
        u8_ptr,
        ctypes.c_size_t,
        u8_ptr,
        ctypes.c_size_t,
        buf_ptr,
    ]
    lib.ctai_open_expanded.restype = ctypes.c_int32

    lib.ctai_multi_open_expanded.argtypes = [
        expanded_kem_ptr,
        policy_ptr,
        u8_ptr,
        ctypes.c_size_t,
        u8_ptr,
        ctypes.c_size_t,
        u8_ptr,
        ctypes.c_size_t,
        buf_ptr,
    ]
    lib.ctai_multi_open_expanded.restype = ctypes.c_int32

    lib.ctai_stream_opener_new_expanded.argtypes = [
        expanded_kem_ptr,
        policy_ptr,
        u8_ptr,
        ctypes.c_size_t,
        opener_ptr_ptr,
    ]
    lib.ctai_stream_opener_new_expanded.restype = ctypes.c_int32

    lib.ctai_seal_prepared.argtypes = [
        prepared_sig_ptr,
        policy_ptr,
        u8_ptr,
        ctypes.c_size_t,
        u8_ptr,
        ctypes.c_size_t,
        u8_ptr,
        ctypes.c_size_t,
        buf_ptr,
    ]
    lib.ctai_seal_prepared.restype = ctypes.c_int32

    lib.ctai_multi_seal_prepared.argtypes = [
        prepared_sig_ptr,
        policy_ptr,
        slice_ptr,
        ctypes.c_size_t,
        ctypes.c_uint32,
        u8_ptr,
        ctypes.c_size_t,
        u8_ptr,
        ctypes.c_size_t,
        buf_ptr,
    ]
    lib.ctai_multi_seal_prepared.restype = ctypes.c_int32

    lib.ctai_sign_prepared.argtypes = [
        prepared_sig_ptr,
        policy_ptr,
        u8_ptr,
        ctypes.c_size_t,
        u8_ptr,
        ctypes.c_size_t,
        ctypes.c_uint8,
        buf_ptr,
    ]
    lib.ctai_sign_prepared.restype = ctypes.c_int32

    lib.ctai_stream_sealer_seal_chunk_into.argtypes = [
        sealer_ptr,
        u8_ptr,
        ctypes.c_size_t,
        ctypes.c_uint8,
        u8_ptr,
        ctypes.c_size_t,
        size_t_ptr,
    ]
    lib.ctai_stream_sealer_seal_chunk_into.restype = ctypes.c_int32

    lib.ctai_stream_opener_open_chunk_into.argtypes = [
        opener_ptr,
        u8_ptr,
        ctypes.c_size_t,
        u8_ptr,
        ctypes.c_size_t,
        size_t_ptr,
    ]
    lib.ctai_stream_opener_open_chunk_into.restype = ctypes.c_int32

    lib.ctai_open_batch_expanded.argtypes = [
        expanded_kem_ptr,
        policy_ptr,
        u8_ptr,
        ctypes.c_size_t,
        slice_ptr,
        slice_ptr,
        ctypes.c_size_t,
        buf_ptr,
        i32_ptr,
    ]
    lib.ctai_open_batch_expanded.restype = ctypes.c_int32

    lib.ctai_verify_batch.argtypes = [
        ctypes.c_uint16,
        policy_ptr,
        u8_ptr,
        ctypes.c_size_t,
        slice_ptr,
        slice_ptr,
        slice_ptr,
        ctypes.c_size_t,
        i32_ptr,
    ]
    lib.ctai_verify_batch.restype = ctypes.c_int32

    # 0x05 Bidirectional Session Channel
    lib.ctai_session_initiate.argtypes = [
        ctypes.c_uint16,
        policy_ptr,
        u8_ptr,
        ctypes.c_size_t,
        u8_ptr,
        ctypes.c_size_t,
        session_pending_ptr_ptr,
        buf_ptr,
    ]
    lib.ctai_session_initiate.restype = ctypes.c_int32

    lib.ctai_session_accept_expanded.argtypes = [
        ctypes.c_uint16,
        policy_ptr,
        expanded_kem_ptr,
        u8_ptr,
        ctypes.c_size_t,
        u8_ptr,
        ctypes.c_size_t,
        session_channel_ptr_ptr,
        buf_ptr,
    ]
    lib.ctai_session_accept_expanded.restype = ctypes.c_int32

    lib.ctai_session_finish_initiator.argtypes = [
        session_pending_ptr,
        u8_ptr,
        ctypes.c_size_t,
        session_channel_ptr_ptr,
    ]
    lib.ctai_session_finish_initiator.restype = ctypes.c_int32

    lib.ctai_session_set_key_phase_limit.argtypes = [
        session_channel_ptr,
        ctypes.c_uint64,
    ]
    lib.ctai_session_set_key_phase_limit.restype = ctypes.c_int32

    lib.ctai_session_frame_wire_len.argtypes = [
        session_channel_ptr,
        ctypes.c_size_t,
        size_t_ptr,
    ]
    lib.ctai_session_frame_wire_len.restype = ctypes.c_int32

    lib.ctai_session_seal_frame_into.argtypes = [
        session_channel_ptr,
        u8_ptr,
        ctypes.c_size_t,
        u8_ptr,
        ctypes.c_size_t,
        size_t_ptr,
    ]
    lib.ctai_session_seal_frame_into.restype = ctypes.c_int32

    lib.ctai_session_open_frame_into.argtypes = [
        session_channel_ptr,
        u8_ptr,
        ctypes.c_size_t,
        u8_ptr,
        ctypes.c_size_t,
        size_t_ptr,
    ]
    lib.ctai_session_open_frame_into.restype = ctypes.c_int32

    lib.ctai_session_initiate_pq_rekey.argtypes = [
        session_channel_ptr,
        policy_ptr,
        u8_ptr,
        ctypes.c_size_t,
        session_pending_rekey_ptr_ptr,
        buf_ptr,
    ]
    lib.ctai_session_initiate_pq_rekey.restype = ctypes.c_int32

    lib.ctai_session_apply_pq_rekey_expanded.argtypes = [
        session_channel_ptr,
        policy_ptr,
        expanded_kem_ptr,
        u8_ptr,
        ctypes.c_size_t,
    ]
    lib.ctai_session_apply_pq_rekey_expanded.restype = ctypes.c_int32

    lib.ctai_session_activate_pq_rekey.argtypes = [
        session_channel_ptr,
        session_pending_rekey_ptr,
    ]
    lib.ctai_session_activate_pq_rekey.restype = ctypes.c_int32

    lib.ctai_session_cancel_pending_pq_rekey.argtypes = [session_channel_ptr]
    lib.ctai_session_cancel_pending_pq_rekey.restype = ctypes.c_int32

    lib.ctai_session_info.argtypes = [
        session_channel_ptr,
        u16_ptr,
        u32_ptr,
        u64_ptr,
        u64_ptr,
    ]
    lib.ctai_session_info.restype = ctypes.c_int32

    lib.ctai_session_pending_free.argtypes = [session_pending_ptr]
    lib.ctai_session_pending_free.restype = None

    lib.ctai_session_channel_free.argtypes = [session_channel_ptr]
    lib.ctai_session_channel_free.restype = None

    lib.ctai_session_pending_rekey_free.argtypes = [session_pending_rekey_ptr]
    lib.ctai_session_pending_rekey_free.restype = None

    # 0x07 Blinded RFC 9162 Merkle-Batched Dual-PQC Signatures
    lib.ctai_merkle_sign_batch_prepared.argtypes = [
        ctypes.c_uint16,
        policy_ptr,
        prepared_sig_ptr,
        slice_ptr,
        ctypes.c_size_t,
        u8_ptr,
        ctypes.c_size_t,
        merkle_batch_ptr_ptr,
    ]
    lib.ctai_merkle_sign_batch_prepared.restype = ctypes.c_int32

    lib.ctai_merkle_batch_header.argtypes = [merkle_batch_ptr, buf_ptr]
    lib.ctai_merkle_batch_header.restype = ctypes.c_int32

    lib.ctai_merkle_batch_leaf_count.argtypes = [merkle_batch_ptr, size_t_ptr]
    lib.ctai_merkle_batch_leaf_count.restype = ctypes.c_int32

    lib.ctai_merkle_batch_extract_proof.argtypes = [
        merkle_batch_ptr,
        ctypes.c_size_t,
        buf_ptr,
    ]
    lib.ctai_merkle_batch_extract_proof.restype = ctypes.c_int32

    lib.ctai_merkle_verify_header.argtypes = [
        ctypes.c_uint16,
        policy_ptr,
        u8_ptr,
        ctypes.c_size_t,
        u8_ptr,
        ctypes.c_size_t,
        u8_ptr,
        ctypes.c_size_t,
        merkle_verified_root_ptr_ptr,
    ]
    lib.ctai_merkle_verify_header.restype = ctypes.c_int32

    lib.ctai_merkle_verify_item_proof.argtypes = [
        merkle_verified_root_ptr,
        u8_ptr,
        ctypes.c_size_t,
        u8_ptr,
        ctypes.c_size_t,
    ]
    lib.ctai_merkle_verify_item_proof.restype = ctypes.c_int32

    lib.ctai_merkle_batch_free.argtypes = [merkle_batch_ptr]
    lib.ctai_merkle_batch_free.restype = None

    lib.ctai_merkle_verified_root_free.argtypes = [merkle_verified_root_ptr]
    lib.ctai_merkle_verified_root_free.restype = None

    # Misuse-Resistant Application Layer (CTAI-CTX-v1, Authenticated Objects,
    # Non-Repudiation Receipts, Atomic Streaming, Fault-Hardened Verification)
    lib.ctai_context_encode_canonical.argtypes = [
        ctypes.c_uint16,
        ctypes.c_uint16,
        ctx_entry_ptr,
        ctypes.c_size_t,
        buf_ptr,
    ]
    lib.ctai_context_encode_canonical.restype = ctypes.c_int32

    lib.ctai_seal_authenticated_object_prepared.argtypes = [
        ctypes.c_uint16,
        policy_ptr,
        u8_ptr,
        ctypes.c_size_t,
        prepared_sig_ptr,
        u8_ptr,
        ctypes.c_size_t,
        u8_ptr,
        ctypes.c_size_t,
        buf_ptr,
    ]
    lib.ctai_seal_authenticated_object_prepared.restype = ctypes.c_int32

    lib.ctai_open_authenticated_object_expanded.argtypes = [
        ctypes.c_uint16,
        policy_ptr,
        expanded_kem_ptr,
        u8_ptr,
        ctypes.c_size_t,
        u8_ptr,
        ctypes.c_size_t,
        u8_ptr,
        ctypes.c_size_t,
        buf_ptr,
    ]
    lib.ctai_open_authenticated_object_expanded.restype = ctypes.c_int32

    lib.ctai_open_authenticated_object_expanded_with_receipt.argtypes = [
        ctypes.c_uint16,
        policy_ptr,
        expanded_kem_ptr,
        u8_ptr,
        ctypes.c_size_t,
        u8_ptr,
        ctypes.c_size_t,
        u8_ptr,
        ctypes.c_size_t,
        buf_ptr,
        buf_ptr,
    ]
    lib.ctai_open_authenticated_object_expanded_with_receipt.restype = ctypes.c_int32

    lib.ctai_verify_ste_receipt.argtypes = [
        ctypes.c_uint16,
        policy_ptr,
        u8_ptr,
        ctypes.c_size_t,
        u8_ptr,
        ctypes.c_size_t,
        u8_ptr,
        ctypes.c_size_t,
        u8_ptr,
        ctypes.c_size_t,
        u8_ptr,
        ctypes.c_size_t,
    ]
    lib.ctai_verify_ste_receipt.restype = ctypes.c_int32

    lib.ctai_atomic_stream_opener_new_expanded.argtypes = [
        ctypes.c_uint16,
        policy_ptr,
        expanded_kem_ptr,
        u8_ptr,
        ctypes.c_size_t,
        ctypes.c_size_t,
        atomic_opener_ptr_ptr,
    ]
    lib.ctai_atomic_stream_opener_new_expanded.restype = ctypes.c_int32

    lib.ctai_atomic_stream_push_chunk.argtypes = [
        atomic_opener_ptr,
        u8_ptr,
        ctypes.c_size_t,
        u8_ptr,
    ]
    lib.ctai_atomic_stream_push_chunk.restype = ctypes.c_int32

    lib.ctai_atomic_stream_finish_and_commit.argtypes = [
        atomic_opener_ptr,
        buf_ptr,
    ]
    lib.ctai_atomic_stream_finish_and_commit.restype = ctypes.c_int32

    lib.ctai_atomic_stream_opener_free.argtypes = [atomic_opener_ptr]
    lib.ctai_atomic_stream_opener_free.restype = None

    lib.ctai_verify_fault_hardened.argtypes = [
        ctypes.c_uint16,
        policy_ptr,
        u8_ptr,
        ctypes.c_size_t,
        u8_ptr,
        ctypes.c_size_t,
        u8_ptr,
        ctypes.c_size_t,
        u8_ptr,
        ctypes.c_size_t,
        buf_ptr,
    ]
    lib.ctai_verify_fault_hardened.restype = ctypes.c_int32

    return lib


def _load_cdll_path(path: Union[str, Path]) -> ctypes.CDLL:
    try:
        lib = ctypes.CDLL(str(path))
    except OSError as exc:
        raise RuntimeError(
            f"Found CTAI FFI library at {path!r}, but failed to load it: {exc}. "
            "Rebuild it from the repository root with: cargo build --release -p ctai-ffi"
        ) from exc
    return _configure_signatures(lib)


def load_library() -> ctypes.CDLL:
    """Locate and load the native ``ctai_ffi`` shared library."""
    lib_name = _platform_lib_filename()
    searched: list[str] = []

    # 1. Explicit CTAI_FFI_LIB override
    env_lib = os.environ.get("CTAI_FFI_LIB")
    if env_lib:
        env_path = Path(env_lib)
        candidate = env_path / lib_name if env_path.is_dir() else env_path
        if candidate.is_file():
            return _load_cdll_path(candidate)
        raise RuntimeError(
            f"CTAI_FFI_LIB is set to {env_lib!r}, but {str(candidate)!r} does not exist. "
            "Build the native library from the repository root with: "
            "cargo build --release -p ctai-ffi"
        )

    # 2. Bundled shared library inside package directory
    pkg_candidate = Path(__file__).resolve().parent / lib_name
    searched.append(str(pkg_candidate))
    if pkg_candidate.is_file():
        return _load_cdll_path(pkg_candidate)

    # 3 & 4. Workspace target/release and target/debug artifacts
    repo_root = _repo_root_from_package()
    if repo_root is not None:
        for profile in ("release", "debug"):
            candidate = repo_root / "target" / profile / lib_name
            searched.append(str(candidate))
            if candidate.is_file():
                return _load_cdll_path(candidate)

    # 5. Standard system library search
    sys_lib = ctypes.util.find_library("ctai_ffi")
    searched.append(f"system search ('ctai_ffi' -> {sys_lib!r})")
    if sys_lib:
        return _load_cdll_path(sys_lib)

    searched_fmt = "\n  - ".join(searched)
    raise RuntimeError(
        "Could not locate the CTQC native FFI library "
        f"({lib_name}).\nSearched:\n  - {searched_fmt}\n\n"
        "Build the native library from the repository root with:\n"
        "  cargo build --release -p ctai-ffi\n"
        "Or set CTAI_FFI_LIB to the compiled shared library path."
    )


def get_lib() -> ctypes.CDLL:
    """Return the cached ``ctai_ffi`` CDLL handle (thread-safe)."""
    global _CACHED_LIB
    lib = _CACHED_LIB
    if lib is None:
        with _LIB_LOCK:
            lib = _CACHED_LIB
            if lib is None:
                lib = load_library()
                _CACHED_LIB = lib
    return lib


def to_c_bytes(
    data: Optional[BufferLike],
    *,
    name: str = "data",
    allow_none: bool = False,
    empty_as_non_null: bool = False,
) -> Tuple[Any, int, Any]:
    """Convert a Python bytes-like object to ``(ptr, len, keepalive)`` for ctypes.

    For mutable ``bytearray`` and ``memoryview`` inputs, bytes are copied into a
    dedicated per-call ``(ctypes.c_uint8 * length)`` buffer wrapped in
    ``_WipeableCBuffer`` so no other Python thread can mutate the buffer while
    ctypes releases the GIL, and no intermediate immutable ``bytes`` copy is
    created via ``memoryview.tobytes()``.
    """
    if data is None:
        if allow_none:
            return None, 0, None
        raise TypeError(f"{name} must be bytes, bytearray, or memoryview, not None")

    if type(data) is bytes:
        length = len(data)
        if length == 0:
            if empty_as_non_null:
                return EMPTY_SENTINEL_PTR, 0, _EMPTY_SENTINEL
            return None, 0, None
        c_buf = ctypes.c_char_p(data)
        ptr = ctypes.cast(c_buf, ctypes.POINTER(ctypes.c_uint8))
        return ptr, length, (data, c_buf, ptr)

    if isinstance(data, bytearray):
        length = len(data)
        if length == 0:
            if empty_as_non_null:
                return EMPTY_SENTINEL_PTR, 0, _EMPTY_SENTINEL
            return None, 0, None
        buf = (ctypes.c_uint8 * length).from_buffer_copy(data)
        keepalive = _WipeableCBuffer(buf, length)
        # Cast from the raw integer address so ctypes.cast does not attach a self-referential
        # _objects dict cycle to buf or an intermediate c_void_p.
        ptr = ctypes.cast(ctypes.addressof(buf), ctypes.POINTER(ctypes.c_uint8))
        return ptr, length, keepalive

    if isinstance(data, bytes):
        # Subclass of bytes
        raw = bytes(data)
        return to_c_bytes(raw, name=name, empty_as_non_null=empty_as_non_null)

    if isinstance(data, memoryview):
        length = data.nbytes
        if length == 0:
            if empty_as_non_null:
                return EMPTY_SENTINEL_PTR, 0, _EMPTY_SENTINEL
            return None, 0, None
        if data.c_contiguous:
            buf = (ctypes.c_uint8 * length).from_buffer_copy(data)
        else:
            buf = _copy_noncontiguous_memoryview(data)
        keepalive = _WipeableCBuffer(buf, length)
        ptr = ctypes.cast(ctypes.addressof(buf), ctypes.POINTER(ctypes.c_uint8))
        return ptr, length, keepalive

    raise TypeError(
        f"{name} must be bytes, bytearray, or memoryview, got {type(data).__name__}"
    )


class ExclusiveOutBuffer:
    """Private per-call ctypes output scratch buffer with post-call copy-back.

    Validates ``out_buf`` upfront as a writable, 1-D, C-contiguous buffer and pins
    a local byte ``memoryview`` export so ``out_buf`` cannot be resized while a
    native call executes with the GIL released. Native code writes exclusively into
    an isolated :class:`_WipeableCBuffer` scratch allocation; callers invoke
    :meth:`commit` only after the native call succeeds, and exiting the context
    manager unconditionally wipes the scratch buffer via ``ctypes.memset`` and
    releases the temporary export view.
    """

    __slots__ = ("ptr", "cap", "_dst_mv", "_scratch")

    def __init__(self, data: WritableBufferLike, *, name: str = "out_buf") -> None:
        self.ptr: Any = None
        self.cap: int = 0
        self._dst_mv: Optional[memoryview] = None
        self._scratch: Optional[_WipeableCBuffer] = None

        if not isinstance(data, (bytearray, memoryview)):
            raise TypeError(
                f"{name} must be a writable bytearray or memoryview, got {type(data).__name__}"
            )

        mv = memoryview(data)
        try:
            if mv.readonly:
                raise TypeError(f"{name} must be writable, got read-only memoryview")
            if mv.ndim != 1:
                raise ValueError(f"{name} must be a 1-D writable buffer, got ndim={mv.ndim}")
            if not mv.c_contiguous:
                raise ValueError(f"{name} must be a C-contiguous writable memoryview")
            cap = mv.nbytes
            if cap == 0:
                mv.release()
                return
            if mv.format != "B":
                byte_mv = mv.cast("B")
                mv.release()
                mv = byte_mv
            buf = (ctypes.c_uint8 * cap)()
            self._scratch = _WipeableCBuffer(buf, cap)
            # Cast from the integer address so ctypes.cast does not create a self-referential
            # _objects cycle keeping the scratch buffer alive until cyclic GC.
            self.ptr = ctypes.cast(ctypes.addressof(buf), ctypes.POINTER(ctypes.c_uint8))
            self.cap = cap
            self._dst_mv = mv
        except BaseException:
            if self._dst_mv is None:
                mv.release()
            self.close()
            raise

    def commit(self, written: int) -> None:
        """Copy ``written`` bytes from the private scratch buffer into ``out_buf``."""
        if written <= 0:
            return
        if self._scratch is None or self._dst_mv is None or written > self.cap:
            raise ValueError(
                f"written length ({written}) exceeds output buffer capacity ({self.cap})"
            )
        src_mv = memoryview(self._scratch.buf).cast("B")
        try:
            self._dst_mv[:written] = src_mv[:written]
        finally:
            src_mv.release()

    def close(self) -> None:
        if self._scratch is not None:
            self._scratch.wipe()
            self._scratch = None
        self.ptr = None
        if self._dst_mv is not None:
            self._dst_mv.release()
            self._dst_mv = None

    def __enter__(self) -> ExclusiveOutBuffer:
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        self.close()

    def __del__(self) -> None:
        try:
            self.close()
        except Exception:
            pass


def buffer_to_bytes(buf: CtaiBuffer) -> bytes:
    """Copy valid bytes out of a ``CtaiBuffer`` before ``ctai_buffer_free``."""
    if not buf.ptr or buf.len == 0:
        return b""
    return ctypes.string_at(buf.ptr, buf.len)


def status_message_from_lib(lib: ctypes.CDLL, status_code: int) -> str:
    """Decode ``ctai_status_message(status_code)`` into a Python ``str``."""
    raw = lib.ctai_status_message(status_code)
    if not raw:
        return f"unknown status code ({status_code})"
    return raw.decode("utf-8", errors="replace")
