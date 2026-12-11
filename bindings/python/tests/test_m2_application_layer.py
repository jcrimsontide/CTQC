"""Tests for the Misuse-Resistant Application Layer wrappers in the CTQC Python SDK."""

from __future__ import annotations

import ctypes
import gc
import struct
import threading
import unittest
from unittest import mock

import ctqc
from ctqc import (
    AtomicStreamOpener,
    AuthenticationFailedError,
    CTX_SCHEMA_CUSTOM,
    CTX_SCHEMA_STANDARD_OBJECT_V1,
    CTX_SCHEMA_STANDARD_RPC_V1,
    DEFAULT_ATOMIC_STREAM_MAX_BYTES,
    EnvelopeType,
    ExpectedContext,
    ExpandedKemKey,
    FLAG_ATTACHED_SIG,
    FLAG_DETACHED_SIG,
    FLAG_NONE,
    InvalidArgumentError,
    KeyEpochExpiredError,
    MalformedHeaderError,
    PRODUCTION_V1_PRESETS,
    Policy,
    PolicyPreset,
    PolicyViolationError,
    PreparedSigKey,
    ProductionV1Client,
    STANDARD_OBJECT_V1_KEYS,
    STANDARD_RPC_V1_KEYS,
    StatusCode,
    StreamSealer,
    StreamStateViolationError,
    Suite,
    encode_canonical_context,
    expand_kem_key,
    inspect_header,
    kem_keygen,
    open_authenticated_object_expanded,
    open_authenticated_object_expanded_with_receipt,
    prepare_sig_key,
    seal,
    seal_authenticated_object_prepared,
    sig_keygen,
    sign,
    sign_prepared,
    verify_signed_fault_hardened,
    verify_ste_receipt,
)
from ctqc._ffi import (
    CTAI_CTX_SCHEMA_CUSTOM,
    CTAI_CTX_SCHEMA_STANDARD_OBJECT_V1,
    CTAI_CTX_SCHEMA_STANDARD_RPC_V1,
    CTAI_DEFAULT_ATOMIC_STREAM_MAX_BYTES,
    CtaiAtomicStreamOpenerHandle,
    CtaiContextEntry,
    get_lib,
)


def _object_entries(
    *,
    tenant: str = "acme-corp",
    application: str = "vault-api",
    purpose: str = "document-encryption",
    record_type: str = "invoice",
    object_id: str = "inv-2026-0001",
    policy_version: str = "2026-01",
) -> dict[str, str]:
    return {
        "tenant": tenant,
        "application": application,
        "purpose": purpose,
        "record_type": record_type,
        "object_id": object_id,
        "policy_version": policy_version,
    }


def _rpc_entries(
    *,
    expires_at_unix: bytes | str = "1893456000",
    not_before_unix: bytes | str | None = None,
    message_id: str = "msg-9910",
    tenant: str = "acme-corp",
) -> dict[str, bytes | str]:
    entries: dict[str, bytes | str] = dict(_object_entries(tenant=tenant, purpose="rpc-call"))
    entries["message_id"] = message_id
    entries["expires_at_unix"] = expires_at_unix
    if not_before_unix is not None:
        entries["not_before_unix"] = not_before_unix
    return entries


class TestM2MetadataAndAbi(unittest.TestCase):
    def test_constants_exports_struct_sizes_and_ffi_signatures(self) -> None:
        self.assertEqual(CTX_SCHEMA_CUSTOM, 0)
        self.assertEqual(CTX_SCHEMA_STANDARD_OBJECT_V1, 1)
        self.assertEqual(CTX_SCHEMA_STANDARD_RPC_V1, 2)
        self.assertEqual(DEFAULT_ATOMIC_STREAM_MAX_BYTES, 64 * 1024 * 1024)

        self.assertEqual(CTAI_CTX_SCHEMA_CUSTOM, 0)
        self.assertEqual(CTAI_CTX_SCHEMA_STANDARD_OBJECT_V1, 1)
        self.assertEqual(CTAI_CTX_SCHEMA_STANDARD_RPC_V1, 2)
        self.assertEqual(CTAI_DEFAULT_ATOMIC_STREAM_MAX_BYTES, 64 * 1024 * 1024)
        self.assertEqual(EnvelopeType.SEEKABLE_ARCHIVE, 0x08)
        self.assertIs(EnvelopeType(0x08), EnvelopeType.SEEKABLE_ARCHIVE)

        self.assertEqual(
            STANDARD_OBJECT_V1_KEYS,
            (
                "tenant",
                "application",
                "purpose",
                "record_type",
                "object_id",
                "policy_version",
            ),
        )
        self.assertEqual(
            STANDARD_RPC_V1_KEYS,
            (
                "tenant",
                "application",
                "purpose",
                "record_type",
                "object_id",
                "policy_version",
                "message_id",
                "expires_at_unix",
            ),
        )

        # Verify CtaiContextEntry ABI layout matches 4 pointer/size_t fields
        self.assertEqual(ctypes.sizeof(CtaiContextEntry), 4 * ctypes.sizeof(ctypes.c_size_t))
        self.assertTrue(issubclass(CtaiAtomicStreamOpenerHandle, ctypes.Structure))

        expected_exports = (
            "AtomicStreamOpener",
            "CTX_SCHEMA_CUSTOM",
            "CTX_SCHEMA_STANDARD_OBJECT_V1",
            "CTX_SCHEMA_STANDARD_RPC_V1",
            "DEFAULT_ATOMIC_STREAM_MAX_BYTES",
            "ExpectedContext",
            "STANDARD_OBJECT_V1_KEYS",
            "STANDARD_RPC_V1_KEYS",
            "encode_canonical_context",
            "open_authenticated_object_expanded",
            "open_authenticated_object_expanded_with_receipt",
            "seal_authenticated_object_prepared",
            "verify_signed_fault_hardened",
            "verify_ste_receipt",
        )
        for name in expected_exports:
            self.assertIn(name, ctqc.__all__)
            self.assertTrue(hasattr(ctqc, name), f"Missing attribute ctqc.{name}")

        lib = get_lib()
        expected_arg_counts = {
            "ctai_context_encode_canonical": (5, ctypes.c_int32),
            "ctai_seal_authenticated_object_prepared": (10, ctypes.c_int32),
            "ctai_open_authenticated_object_expanded": (10, ctypes.c_int32),
            "ctai_open_authenticated_object_expanded_with_receipt": (11, ctypes.c_int32),
            "ctai_verify_ste_receipt": (12, ctypes.c_int32),
            "ctai_atomic_stream_opener_new_expanded": (7, ctypes.c_int32),
            "ctai_atomic_stream_push_chunk": (4, ctypes.c_int32),
            "ctai_atomic_stream_finish_and_commit": (2, ctypes.c_int32),
            "ctai_atomic_stream_opener_free": (1, None),
            "ctai_verify_fault_hardened": (11, ctypes.c_int32),
        }
        for sym, (arg_count, restype) in expected_arg_counts.items():
            fn = getattr(lib, sym)
            self.assertEqual(len(fn.argtypes), arg_count, f"{sym} argtypes count mismatch")
            self.assertEqual(fn.restype, restype, f"{sym} restype mismatch")


class TestExpectedContextAndCanonicalAad(unittest.TestCase):
    def test_standard_object_v1_order_independent_utf8_and_immutability(self) -> None:
        mutable_val = bytearray(b"inv-2026-mutable")
        forward: dict[str, bytes | bytearray | memoryview | str] = {
            "tenant": "kingston-team-\u2713",
            "application": b"billing-svc",
            "purpose": "object-storage",
            "record_type": memoryview(b"ledger"),
            "object_id": mutable_val,
            "policy_version": "v1",
        }
        reversed_entries = dict(reversed(list(forward.items())))

        ctx_fwd = ExpectedContext.standard_object_v1(forward)
        ctx_rev = ExpectedContext.standard_object_v1(reversed_entries)

        aad_fwd = ctx_fwd.to_canonical_aad()
        aad_rev = ctx_rev.to_canonical_aad()
        aad_fn = encode_canonical_context(
            forward,
            schema_kind=CTX_SCHEMA_STANDARD_OBJECT_V1,
            schema_version=1,
        )

        self.assertTrue(aad_fwd.startswith(b"CTAI-CTX-v1\x00"))
        self.assertEqual(aad_fwd, aad_rev)
        self.assertEqual(aad_fwd, aad_fn)
        self.assertEqual(ctx_fwd, ctx_rev)
        self.assertEqual(ctx_fwd.schema_kind, CTX_SCHEMA_STANDARD_OBJECT_V1)
        self.assertEqual(ctx_fwd.schema_version, 1)

        # Mutating caller containers after construction must not affect canonical AAD
        mutable_val[:] = b"X" * len(mutable_val)
        forward["tenant"] = "mutated-tenant"
        self.assertEqual(ctx_fwd.to_canonical_aad(), aad_rev)

    def test_standard_rpc_v1_ascii_and_be_i64_timestamps_and_bounds(self) -> None:
        exp_ts = 1_893_456_000
        nb_ts = 1_893_455_000

        rpc_ascii = ExpectedContext.standard_rpc_v1(
            _rpc_entries(expires_at_unix=str(exp_ts), not_before_unix=str(nb_ts))
        )
        self.assertTrue(rpc_ascii.to_canonical_aad().startswith(b"CTAI-CTX-v1\x00"))
        self.assertEqual(rpc_ascii.schema_kind, CTX_SCHEMA_STANDARD_RPC_V1)
        self.assertEqual(rpc_ascii.schema_version, 1)

        rpc_be = ExpectedContext.standard_rpc_v1(
            _rpc_entries(
                expires_at_unix=struct.pack(">q", exp_ts),
                not_before_unix=struct.pack(">q", nb_ts),
            )
        )
        self.assertTrue(rpc_be.to_canonical_aad().startswith(b"CTAI-CTX-v1\x00"))

        # not_before_unix > expires_at_unix must fail closed with PolicyViolationError
        with self.assertRaises(PolicyViolationError):
            ExpectedContext.standard_rpc_v1(
                _rpc_entries(expires_at_unix=str(nb_ts), not_before_unix=str(exp_ts))
            )
        with self.assertRaises(PolicyViolationError):
            ExpectedContext.standard_rpc_v1(
                _rpc_entries(
                    expires_at_unix=struct.pack(">q", nb_ts),
                    not_before_unix=struct.pack(">q", exp_ts),
                )
            )

        # Non-numeric expires_at_unix must fail with PolicyViolationError
        with self.assertRaises(PolicyViolationError):
            ExpectedContext.standard_rpc_v1(_rpc_entries(expires_at_unix="not-a-timestamp"))

    def test_custom_schema_and_validation_rejections(self) -> None:
        custom_ctx = ExpectedContext.custom({"domain": "custom-ops", "seq": b"\x01\x02"}, schema_version=3)
        custom_aad = custom_ctx.to_canonical_aad()
        self.assertTrue(custom_aad.startswith(b"CTAI-CTX-v1\x00\x00\x03"))
        self.assertEqual(custom_ctx.schema_kind, CTX_SCHEMA_CUSTOM)
        self.assertEqual(custom_ctx.schema_version, 3)

        # Custom schema_version == 0 rejected with PolicyViolationError
        with self.assertRaises(PolicyViolationError) as ver_err:
            ExpectedContext.custom({"domain": "x"}, schema_version=0)
        self.assertEqual(ver_err.exception.status_code, StatusCode.POLICY_VIOLATION)

        # Missing required context key in standard_object_v1 -> PolicyViolationError
        for missing_key in STANDARD_OBJECT_V1_KEYS:
            incomplete = _object_entries()
            del incomplete[missing_key]
            with self.subTest(missing_key=missing_key):
                with self.assertRaises(PolicyViolationError) as err:
                    ExpectedContext.standard_object_v1(incomplete)
                self.assertEqual(err.exception.status_code, StatusCode.POLICY_VIOLATION)

        # Missing required key in standard_rpc_v1 -> PolicyViolationError
        for missing_key in ("message_id", "expires_at_unix"):
            incomplete_rpc = _rpc_entries()
            del incomplete_rpc[missing_key]
            with self.subTest(rpc_missing=missing_key):
                with self.assertRaises(PolicyViolationError):
                    ExpectedContext.standard_rpc_v1(incomplete_rpc)

        # Empty key / empty value rejected with PolicyViolationError
        with self.assertRaises(PolicyViolationError):
            ExpectedContext.custom({"": "nonempty"})
        with self.assertRaises(PolicyViolationError):
            ExpectedContext.custom({"key": ""})
        with self.assertRaises(PolicyViolationError):
            ExpectedContext.custom({"key": b""})

        # Duplicate keys rejected with PolicyViolationError
        dup_pairs = list(_object_entries().items()) + [("tenant", "other-tenant")]
        with self.assertRaises(PolicyViolationError) as dup_err:
            encode_canonical_context(dup_pairs, schema_kind=CTX_SCHEMA_STANDARD_OBJECT_V1)
        self.assertEqual(dup_err.exception.status_code, StatusCode.POLICY_VIOLATION)

        with self.assertRaises(PolicyViolationError):
            ExpectedContext.custom([("k", "v1"), ("k", "v2")])  # type: ignore[arg-type]

        # Duplicate via mixed bytes and str keys decoding to the same UTF-8 key
        with self.assertRaises(PolicyViolationError):
            ExpectedContext.custom({b"k": b"v1", "k": "v2"})  # type: ignore[arg-type]

        # Empty entries -> PolicyViolationError
        with self.assertRaises(PolicyViolationError) as empty_err:
            ExpectedContext.custom({})
        self.assertEqual(empty_err.exception.status_code, StatusCode.POLICY_VIOLATION)
        with self.assertRaises(PolicyViolationError):
            encode_canonical_context([], schema_kind=CTX_SCHEMA_CUSTOM)

        # Unknown schema_kind / wrong standard schema_version / non-UTF-8 key / lone surrogate
        with self.assertRaises(InvalidArgumentError):
            encode_canonical_context({"a": "b"}, schema_kind=99, schema_version=1)
        with self.assertRaises(InvalidArgumentError):
            encode_canonical_context(
                _object_entries(),
                schema_kind=CTX_SCHEMA_STANDARD_OBJECT_V1,
                schema_version=2,
            )
        with self.assertRaises(InvalidArgumentError):
            encode_canonical_context([(b"\xff\xfe", b"val")], schema_kind=CTX_SCHEMA_CUSTOM)
        with self.assertRaises(InvalidArgumentError):
            ExpectedContext.custom({"\ud800": "val"})
        with self.assertRaises(InvalidArgumentError):
            ExpectedContext.custom({"k": "\ud800"})

        # Bad container / element types -> TypeError
        with self.assertRaises(TypeError):
            ExpectedContext.custom("not-a-mapping")  # type: ignore[arg-type]
        with self.assertRaises(TypeError):
            ExpectedContext.custom(b"not-a-mapping")  # type: ignore[arg-type]
        with self.assertRaises(TypeError):
            ExpectedContext.custom({123: "val"})  # type: ignore[dict-item]
        with self.assertRaises(TypeError):
            ExpectedContext.custom({"k": 123})  # type: ignore[dict-item]
        with self.assertRaises(TypeError):
            encode_canonical_context({"k": "v"}, schema_kind=True)  # type: ignore[arg-type]
        with self.assertRaises(TypeError):
            ExpectedContext.custom({"k": "v"}, schema_version=True)  # type: ignore[arg-type]


class TestAuthenticatedObjectsAndReceipts(unittest.TestCase):
    PROD_MATRIX = [
        (Suite.SOVEREIGN_MAX_FRODO, Policy.production_v1_sovereign(min_key_epoch=2), "0x0102/sovereign"),
        (Suite.INTEROP_XWING, Policy.production_v1_compact(min_key_epoch=2), "0x0201/compact"),
        (Suite.SOVEREIGN_MAX_FRODO, Policy.production_v1_any(min_key_epoch=2), "0x0102/any"),
        (Suite.INTEROP_XWING, Policy.production_v1_any(min_key_epoch=2), "0x0201/any"),
    ]

    def test_authenticated_object_roundtrip_receipt_and_misuse_rejections(self) -> None:
        ctx_tenant_a = ExpectedContext.standard_object_v1(_object_entries(tenant="tenant-alpha"))
        ctx_tenant_b = ExpectedContext.standard_object_v1(_object_entries(tenant="tenant-beta"))
        raw_canonical_aad = ctx_tenant_a.to_canonical_aad()

        for suite, pol, label in self.PROD_MATRIX:
            with self.subTest(case=label):
                # Explicitly confirm policy has require_sender_signature=False so we prove
                # authenticated object helpers unconditionally enforce StE sender signatures.
                self.assertFalse(pol.require_sender_signature)

                with kem_keygen(suite=suite, key_epoch=2) as recip, \
                     kem_keygen(suite=suite, key_epoch=2) as other_recip, \
                     expand_kem_key(suite, recip.sk_seed, epoch=2) as recip_dk, \
                     sig_keygen(suite=suite, key_epoch=2) as alice, \
                     sig_keygen(suite=suite, key_epoch=2) as eve, \
                     prepare_sig_key(suite, alice.sk_seed, epoch=2) as alice_prep:
                    payload = f"authenticated-object-{label}".encode("utf-8")

                    # 1. Seal + Open with ExpectedContext
                    env = seal_authenticated_object_prepared(
                        suite,
                        recip.ek,
                        alice_prep,
                        payload,
                        ctx_tenant_a,
                        policy=pol,
                    )
                    hdr = inspect_header(env)
                    self.assertEqual(hdr.suite_id, suite)
                    self.assertEqual(hdr.envelope_type, EnvelopeType.SINGLE_RECIP)
                    self.assertEqual(hdr.flags, FLAG_ATTACHED_SIG)
                    self.assertEqual(hdr.key_epoch, 2)

                    opened = open_authenticated_object_expanded(
                        suite,
                        recip_dk,
                        alice.vk,
                        env,
                        ctx_tenant_a,
                        policy=pol,
                    )
                    self.assertEqual(opened, payload)

                    # 2. Pre-encoded canonical bytes + empty plaintext accepted
                    empty_env = seal_authenticated_object_prepared(
                        suite,
                        recip.ek,
                        alice_prep,
                        b"",
                        raw_canonical_aad,
                        policy=pol,
                    )
                    self.assertEqual(
                        open_authenticated_object_expanded(
                            suite,
                            recip_dk,
                            alice.vk,
                            empty_env,
                            raw_canonical_aad,
                            policy=pol,
                        ),
                        b"",
                    )

                    # 3. Open with Malone-Lee StE non-repudiation receipt & third-party verify
                    opened_pt, receipt = open_authenticated_object_expanded_with_receipt(
                        suite,
                        recip_dk,
                        alice.vk,
                        env,
                        ctx_tenant_a,
                        policy=pol,
                    )
                    self.assertEqual(opened_pt, payload)
                    self.assertIsInstance(receipt, bytes)
                    self.assertGreater(len(receipt), 0)

                    # Auditor verifies with ONLY public sender_vk and expected_recipient_ek (no recipient private key)
                    verify_ste_receipt(suite, alice.vk, recip.ek, opened_pt, ctx_tenant_a, receipt, policy=pol)
                    verify_ste_receipt(suite, alice.vk, recip.ek, opened_pt, raw_canonical_aad, receipt, policy=pol)

                    # 4. Wrong recipient EK / tampered receipt / wrong payload / tenant swap / wrong sender_vk rejected
                    with self.assertRaises(AuthenticationFailedError):
                        verify_ste_receipt(
                            suite,
                            alice.vk,
                            other_recip.ek,
                            opened_pt,
                            ctx_tenant_a,
                            receipt,
                            policy=pol,
                        )

                    tampered_receipt = bytearray(receipt)
                    tampered_receipt[-1] ^= 0x01
                    with self.assertRaises(AuthenticationFailedError):
                        verify_ste_receipt(
                            suite,
                            alice.vk,
                            recip.ek,
                            opened_pt,
                            ctx_tenant_a,
                            tampered_receipt,
                            policy=pol,
                        )

                    with self.assertRaises(AuthenticationFailedError):
                        verify_ste_receipt(
                            suite,
                            alice.vk,
                            recip.ek,
                            b"different-plaintext",
                            ctx_tenant_a,
                            receipt,
                            policy=pol,
                        )

                    with self.assertRaises(AuthenticationFailedError):
                        verify_ste_receipt(
                            suite,
                            alice.vk,
                            recip.ek,
                            opened_pt,
                            ctx_tenant_b,
                            receipt,
                            policy=pol,
                        )

                    with self.assertRaises(AuthenticationFailedError):
                        verify_ste_receipt(
                            suite,
                            eve.vk,
                            recip.ek,
                            opened_pt,
                            ctx_tenant_a,
                            receipt,
                            policy=pol,
                        )

                    with self.assertRaises(MalformedHeaderError):
                        verify_ste_receipt(suite, alice.vk, recip.ek, opened_pt, ctx_tenant_a, b"", policy=pol)

                    # 5. Tenant swap rejected on open & open_with_receipt
                    with self.assertRaises(AuthenticationFailedError):
                        open_authenticated_object_expanded(
                            suite,
                            recip_dk,
                            alice.vk,
                            env,
                            ctx_tenant_b,
                            policy=pol,
                        )
                    with self.assertRaises(AuthenticationFailedError):
                        open_authenticated_object_expanded_with_receipt(
                            suite,
                            recip_dk,
                            alice.vk,
                            env,
                            ctx_tenant_b,
                            policy=pol,
                        )

                    # 6. Wrong expected_sender_vk rejected
                    with self.assertRaises(AuthenticationFailedError):
                        open_authenticated_object_expanded(
                            suite,
                            recip_dk,
                            eve.vk,
                            env,
                            ctx_tenant_a,
                            policy=pol,
                        )

                    # 7. Unsigned-envelope downgrade rejected even though policy.require_sender_signature=False
                    unsigned_env = seal(
                        recip.ek,
                        payload,
                        aad=raw_canonical_aad,
                        suite=suite,
                        policy=pol,
                    )
                    self.assertEqual(inspect_header(unsigned_env).flags, FLAG_NONE)
                    with self.assertRaises(PolicyViolationError) as dn_err:
                        open_authenticated_object_expanded(
                            suite,
                            recip_dk,
                            alice.vk,
                            unsigned_env,
                            ctx_tenant_a,
                            policy=pol,
                        )
                    self.assertEqual(dn_err.exception.status_code, StatusCode.POLICY_VIOLATION)
                    with self.assertRaises(PolicyViolationError):
                        open_authenticated_object_expanded_with_receipt(
                            suite,
                            recip_dk,
                            alice.vk,
                            unsigned_env,
                            ctx_tenant_a,
                            policy=pol,
                        )

                    # 8. Non-canonical raw AAD rejected everywhere
                    for bad_aad in (b"tenant=tenant-alpha", b""):
                        with self.assertRaises(MalformedHeaderError):
                            seal_authenticated_object_prepared(
                                suite,
                                recip.ek,
                                alice_prep,
                                payload,
                                bad_aad,
                                policy=pol,
                            )
                        with self.assertRaises(MalformedHeaderError):
                            open_authenticated_object_expanded(
                                suite,
                                recip_dk,
                                alice.vk,
                                env,
                                bad_aad,
                                policy=pol,
                            )
                        with self.assertRaises(MalformedHeaderError):
                            open_authenticated_object_expanded_with_receipt(
                                suite,
                                recip_dk,
                                alice.vk,
                                env,
                                bad_aad,
                                policy=pol,
                            )
                        with self.assertRaises(MalformedHeaderError):
                            verify_ste_receipt(
                                suite,
                                alice.vk,
                                recip.ek,
                                opened_pt,
                                bad_aad,
                                receipt,
                                policy=pol,
                            )

    def test_authenticated_object_argument_type_suite_and_policy_checks(self) -> None:
        ctx = ExpectedContext.standard_object_v1(_object_entries())
        pol_compact = Policy.production_v1_compact(min_key_epoch=1)
        pol_sov = Policy.production_v1_sovereign(min_key_epoch=1)

        with kem_keygen(suite=Suite.INTEROP_XWING, key_epoch=1) as recip, \
             ExpandedKemKey.from_keypair(recip) as recip_dk, \
             sig_keygen(suite=Suite.INTEROP_XWING, key_epoch=1) as sender, \
             PreparedSigKey.from_keypair(sender) as sender_prep:
            # Cross-policy suite rejection (0x0201 blocked by production_v1_sovereign)
            with self.assertRaises(PolicyViolationError):
                seal_authenticated_object_prepared(
                    Suite.INTEROP_XWING,
                    recip.ek,
                    sender_prep,
                    b"x",
                    ctx,
                    policy=pol_sov,
                )

            # Suite mismatch between suite_id and key handle -> InvalidArgumentError
            with self.assertRaises(InvalidArgumentError):
                seal_authenticated_object_prepared(
                    Suite.SOVEREIGN_MAX_FRODO,
                    recip.ek,
                    sender_prep,
                    b"x",
                    ctx,
                    policy=pol_sov,
                )

            env = seal_authenticated_object_prepared(
                Suite.INTEROP_XWING,
                recip.ek,
                sender_prep,
                b"hello",
                ctx,
                policy=pol_compact,
            )

            with self.assertRaises(InvalidArgumentError):
                open_authenticated_object_expanded(
                    Suite.SOVEREIGN_MAX_FRODO,
                    recip_dk,
                    sender.vk,
                    env,
                    ctx,
                    policy=pol_sov,
                )

            # Empty sender_vk -> MalformedHeaderError (not NullPointerError)
            with self.assertRaises(MalformedHeaderError):
                open_authenticated_object_expanded(
                    Suite.INTEROP_XWING,
                    recip_dk,
                    b"",
                    env,
                    ctx,
                    policy=pol_compact,
                )

            # Wrong handle/context types -> TypeError
            with self.assertRaises(TypeError):
                seal_authenticated_object_prepared(
                    Suite.INTEROP_XWING,
                    recip.ek,
                    sender,  # type: ignore[arg-type]
                    b"x",
                    ctx,
                    policy=pol_compact,
                )
            with self.assertRaises(TypeError):
                open_authenticated_object_expanded(
                    Suite.INTEROP_XWING,
                    recip,  # type: ignore[arg-type]
                    sender.vk,
                    env,
                    ctx,
                    policy=pol_compact,
                )
            with self.assertRaises(TypeError):
                open_authenticated_object_expanded(
                    Suite.INTEROP_XWING,
                    recip_dk,
                    None,  # type: ignore[arg-type]
                    env,
                    ctx,
                    policy=pol_compact,
                )
            with self.assertRaises(TypeError):
                seal_authenticated_object_prepared(
                    Suite.INTEROP_XWING,
                    recip.ek,
                    sender_prep,
                    b"x",
                    None,  # type: ignore[arg-type]
                    policy=pol_compact,
                )

        # Closed key handles raise RuntimeError
        with self.assertRaises(RuntimeError):
            seal_authenticated_object_prepared(
                Suite.INTEROP_XWING,
                recip.ek,
                sender_prep,
                b"x",
                ctx,
                policy=pol_compact,
            )
        with self.assertRaises(RuntimeError):
            open_authenticated_object_expanded(
                Suite.INTEROP_XWING,
                recip_dk,
                sender.vk,
                env,
                ctx,
                policy=pol_compact,
            )


class TestAtomicStreamOpener(unittest.TestCase):
    PROD_MATRIX = [
        (Suite.SOVEREIGN_MAX_FRODO, Policy.production_v1_sovereign(min_key_epoch=2), "0x0102/sovereign"),
        (Suite.INTEROP_XWING, Policy.production_v1_compact(min_key_epoch=2), "0x0201/compact"),
        (Suite.SOVEREIGN_MAX_FRODO, Policy.production_v1_any(min_key_epoch=2), "0x0102/any"),
        (Suite.INTEROP_XWING, Policy.production_v1_any(min_key_epoch=2), "0x0201/any"),
    ]

    def test_atomic_stream_commit_truncation_double_commit_poison_and_cap(self) -> None:
        ctx_a = ExpectedContext.standard_object_v1(_object_entries(tenant="stream-alpha"))
        ctx_b = ExpectedContext.standard_object_v1(_object_entries(tenant="stream-beta"))
        aad_a = ctx_a.to_canonical_aad()

        for suite, pol, label in self.PROD_MATRIX:
            with self.subTest(case=label):
                with kem_keygen(suite=suite, key_epoch=2) as recip, \
                     expand_kem_key(suite, recip.sk_seed, epoch=2) as recip_dk:
                    with StreamSealer(recip.ek, aad=aad_a, suite=suite, policy=pol) as sealer:
                        c0 = sealer.seal_chunk(b"part-0|", is_final=False)
                        c1 = sealer.seal_chunk(b"part-1|", is_final=False)
                        c2 = sealer.seal_chunk(b"part-2-eof", is_final=True)

                    # 1. Happy path: push_chunk returns bool only; finish_and_commit releases full plaintext
                    with AtomicStreamOpener.open_expanded(
                        suite,
                        recip_dk,
                        ctx_a,
                        policy=pol,
                    ) as opener:
                        is_final_0 = opener.push_chunk(c0)
                        is_final_1 = opener.push_chunk(c1)
                        is_final_2 = opener.push_chunk(c2)
                        self.assertIs(is_final_0, False)
                        self.assertIs(is_final_1, False)
                        self.assertIs(is_final_2, True)

                        plaintext = opener.finish_and_commit()
                        self.assertEqual(plaintext, b"part-0|part-1|part-2-eof")

                        # Double commit MUST be rejected
                        with self.assertRaises(StreamStateViolationError):
                            opener.finish_and_commit()

                        # Push after commit MUST be rejected
                        with self.assertRaises(StreamStateViolationError):
                            opener.push_chunk(c2)

                    # Closed opener rejects subsequent calls; close() is idempotent
                    self.assertTrue(opener.closed)
                    opener.close()
                    with self.assertRaises(StreamStateViolationError):
                        opener.push_chunk(c0)
                    with self.assertRaises(StreamStateViolationError):
                        opener.finish_and_commit()

                    # 2. Truncated stream (missing terminal chunk) rejected on finish_and_commit
                    with AtomicStreamOpener.open_expanded(
                        suite,
                        recip_dk,
                        aad_a,
                        policy=pol,
                    ) as trunc_opener:
                        self.assertIs(trunc_opener.push_chunk(c0), False)
                        self.assertIs(trunc_opener.push_chunk(c1), False)
                        with self.assertRaises(StreamStateViolationError):
                            trunc_opener.finish_and_commit()
                        # Poisoned/consumed after failed commit
                        with self.assertRaises(StreamStateViolationError):
                            trunc_opener.push_chunk(c2)

                    # 3. Empty stream (no chunks pushed) rejected on finish_and_commit
                    with AtomicStreamOpener.open_expanded(
                        suite,
                        recip_dk,
                        ctx_a,
                        policy=pol,
                    ) as empty_opener:
                        with self.assertRaises(StreamStateViolationError):
                            empty_opener.finish_and_commit()

                    # 4. Tampered chunk poisons opener and prevents commit
                    tampered_c1 = bytearray(c1)
                    tampered_c1[-1] ^= 0xFF
                    with AtomicStreamOpener.open_expanded(
                        suite,
                        recip_dk,
                        ctx_a,
                        policy=pol,
                    ) as bad_opener:
                        self.assertIs(bad_opener.push_chunk(c0), False)
                        with self.assertRaises(AuthenticationFailedError):
                            bad_opener.push_chunk(tampered_c1)
                        with self.assertRaises(StreamStateViolationError):
                            bad_opener.finish_and_commit()

                    # 5. Tenant swap rejected
                    with AtomicStreamOpener.open_expanded(
                        suite,
                        recip_dk,
                        ctx_b,
                        policy=pol,
                    ) as wrong_ctx_opener:
                        with self.assertRaises(AuthenticationFailedError):
                            wrong_ctx_opener.push_chunk(c0)

                    # 6. max_output_bytes cap enforced
                    with AtomicStreamOpener.open_expanded(
                        suite,
                        recip_dk,
                        ctx_a,
                        policy=pol,
                        max_output_bytes=10,
                    ) as capped_opener:
                        self.assertIs(capped_opener.push_chunk(c0), False)  # 7 bytes <= 10
                        with self.assertRaises(StreamStateViolationError):
                            capped_opener.push_chunk(c1)  # 14 bytes > 10
                        with self.assertRaises(StreamStateViolationError):
                            capped_opener.finish_and_commit()

    def test_atomic_stream_survives_closing_key_lifecycle_validation_and_concurrency(self) -> None:
        suite = Suite.INTEROP_XWING
        pol = Policy.production_v1_compact(min_key_epoch=1)
        ctx = ExpectedContext.standard_object_v1(_object_entries())

        with kem_keygen(suite=suite, key_epoch=1) as recip:
            with StreamSealer(recip.ek, aad=ctx.to_canonical_aad(), suite=suite, policy=pol) as sealer:
                chunks = [
                    sealer.seal_chunk(f"chunk-{i}|".encode("utf-8"), is_final=(i == 3))
                    for i in range(4)
                ]

            # Opener retains internal Arc<ExpandedKey> even if caller closes ExpandedKemKey first
            dk = expand_kem_key(suite, recip.sk_seed, epoch=1)
            opener = AtomicStreamOpener.open_expanded(suite, dk, ctx, policy=pol)
            dk.close()
            with opener:
                for idx, chunk in enumerate(chunks):
                    self.assertIs(opener.push_chunk(chunk), idx == 3)
                self.assertEqual(
                    opener.finish_and_commit(),
                    b"chunk-0|chunk-1|chunk-2|chunk-3|",
                )

            with expand_kem_key(suite, recip.sk_seed, epoch=1) as dk2:
                # Non-canonical raw AAD rejected
                with self.assertRaises(MalformedHeaderError):
                    AtomicStreamOpener.open_expanded(suite, dk2, b"raw-aad", policy=pol)
                with self.assertRaises(MalformedHeaderError):
                    AtomicStreamOpener.open_expanded(suite, dk2, b"", policy=pol)

                # require_sender_signature=True rejected for 0x04 StreamChunk
                sig_pol = Policy.production_v1_compact(min_key_epoch=1, require_sender_signature=True)
                with self.assertRaises(PolicyViolationError):
                    AtomicStreamOpener.open_expanded(suite, dk2, ctx, policy=sig_pol)

                # Suite mismatch -> InvalidArgumentError
                with self.assertRaises(InvalidArgumentError):
                    AtomicStreamOpener.open_expanded(
                        Suite.SOVEREIGN_MAX_FRODO,
                        dk2,
                        ctx,
                        policy=Policy.production_v1_sovereign(),
                    )

                # Negative or > 256 MiB max_output_bytes -> InvalidArgumentError; bool -> TypeError
                with self.assertRaises(InvalidArgumentError):
                    AtomicStreamOpener.open_expanded(suite, dk2, ctx, policy=pol, max_output_bytes=-1)
                with self.assertRaises(InvalidArgumentError) as cap_err:
                    AtomicStreamOpener.open_expanded(
                        suite,
                        dk2,
                        ctx,
                        policy=pol,
                        max_output_bytes=256 * 1024 * 1024 + 1,
                    )
                self.assertEqual(cap_err.exception.status_code, StatusCode.INVALID_ARGUMENT)
                with self.assertRaises(TypeError):
                    AtomicStreamOpener.open_expanded(
                        suite,
                        dk2,
                        ctx,
                        policy=pol,
                        max_output_bytes=True,  # type: ignore[arg-type]
                    )

                # Direct instantiation forbidden
                with self.assertRaises(TypeError):
                    AtomicStreamOpener()

                # Uncommitted opener abandoned to GC safely invokes native free
                abandoned = AtomicStreamOpener.open_expanded(suite, dk2, ctx, policy=pol)
                abandoned.push_chunk(chunks[0])
                del abandoned
                gc.collect()

                # Post-init exception frees newly allocated native handle
                lib = get_lib()
                with mock.patch.object(
                    AtomicStreamOpener,
                    "_from_handle",
                    side_effect=RuntimeError("post-init-boom"),
                ), mock.patch.object(
                    lib,
                    "ctai_atomic_stream_opener_free",
                    wraps=lib.ctai_atomic_stream_opener_free,
                ) as free_spy:
                    with self.assertRaisesRegex(RuntimeError, "post-init-boom"):
                        AtomicStreamOpener.open_expanded(suite, dk2, ctx, policy=pol)
                    self.assertEqual(free_spy.call_count, 1)

                # Concurrent push_chunk / finish_and_commit / close safety
                conc_opener = AtomicStreamOpener.open_expanded(suite, dk2, ctx, policy=pol)
                barrier = threading.Barrier(5)
                errors: list[BaseException] = []

                def push_worker(chunk_bytes: bytes) -> None:
                    try:
                        barrier.wait(timeout=5)
                        for _ in range(4):
                            try:
                                conc_opener.push_chunk(chunk_bytes)
                            except (StreamStateViolationError, AuthenticationFailedError):
                                pass
                    except BaseException as exc:  # pragma: no cover
                        errors.append(exc)

                def close_worker() -> None:
                    try:
                        barrier.wait(timeout=5)
                        try:
                            conc_opener.finish_and_commit()
                        except StreamStateViolationError:
                            pass
                        conc_opener.close()
                        conc_opener.close()
                    except BaseException as exc:  # pragma: no cover
                        errors.append(exc)

                threads = [
                    threading.Thread(target=push_worker, args=(c,)) for c in chunks
                ] + [threading.Thread(target=close_worker)]
                for t in threads:
                    t.start()
                for t in threads:
                    t.join(timeout=10)
                    self.assertFalse(t.is_alive())
                self.assertEqual(errors, [])
                self.assertTrue(conc_opener.closed)


class TestFaultHardenedVerify(unittest.TestCase):
    PROD_MATRIX = [
        (Suite.SOVEREIGN_MAX_FRODO, Policy.production_v1_sovereign(min_key_epoch=3), "0x0102/sovereign"),
        (Suite.INTEROP_XWING, Policy.production_v1_compact(min_key_epoch=3), "0x0201/compact"),
        (Suite.SOVEREIGN_MAX_FRODO, Policy.production_v1_any(min_key_epoch=3), "0x0102/any"),
        (Suite.INTEROP_XWING, Policy.production_v1_any(min_key_epoch=3), "0x0201/any"),
    ]

    def test_fault_hardened_attached_detached_and_tamper_rejections(self) -> None:
        ctx = ExpectedContext.standard_object_v1(_object_entries(purpose="firmware-release"))

        for suite, pol, label in self.PROD_MATRIX:
            with self.subTest(case=label):
                with sig_keygen(suite=suite, key_epoch=3) as signer, \
                     sig_keygen(suite=suite, key_epoch=3) as eve, \
                     PreparedSigKey.from_keypair(signer) as signer_prep:
                    msg = f"fault-hardened-payload-{label}".encode("utf-8")
                    aad = f"aad-{label}".encode("utf-8")

                    # 1. Attached signature (raw AAD and ExpectedContext AAD)
                    attached = sign_prepared(signer_prep, msg, aad=aad, detached=False, policy=pol)
                    recovered = verify_signed_fault_hardened(
                        suite,
                        signer.vk,
                        attached,
                        aad=aad,
                        policy=pol,
                    )
                    self.assertEqual(recovered, msg)

                    attached_ctx = sign_prepared(
                        signer_prep,
                        msg,
                        aad=ctx.to_canonical_aad(),
                        detached=False,
                        policy=pol,
                    )
                    self.assertEqual(
                        verify_signed_fault_hardened(
                            suite,
                            signer.vk,
                            attached_ctx,
                            aad=ctx,
                            policy=pol,
                        ),
                        msg,
                    )

                    # Tampered attached envelope rejected
                    bad_att = bytearray(attached)
                    bad_att[-1] ^= 0x01
                    with self.assertRaises(AuthenticationFailedError):
                        verify_signed_fault_hardened(suite, signer.vk, bad_att, aad=aad, policy=pol)

                    # Wrong AAD / wrong sender_vk rejected
                    with self.assertRaises(AuthenticationFailedError):
                        verify_signed_fault_hardened(
                            suite,
                            signer.vk,
                            attached,
                            aad=b"wrong-aad",
                            policy=pol,
                        )
                    with self.assertRaises(AuthenticationFailedError):
                        verify_signed_fault_hardened(suite, eve.vk, attached, aad=aad, policy=pol)

                    # Providing detached_payload for attached envelope rejected
                    with self.assertRaises(MalformedHeaderError):
                        verify_signed_fault_hardened(
                            suite,
                            signer.vk,
                            attached,
                            aad=aad,
                            policy=pol,
                            detached_payload=msg,
                        )

                    # 2. Detached signature (including empty 0-byte payload)
                    detached = sign_prepared(signer_prep, msg, aad=aad, detached=True, policy=pol)
                    self.assertEqual(inspect_header(detached).flags, FLAG_DETACHED_SIG)
                    self.assertEqual(
                        verify_signed_fault_hardened(
                            suite,
                            signer.vk,
                            detached,
                            aad=aad,
                            policy=pol,
                            detached_payload=msg,
                        ),
                        b"",
                    )

                    # Tampered detached payload / missing detached payload rejected
                    with self.assertRaises(AuthenticationFailedError):
                        verify_signed_fault_hardened(
                            suite,
                            signer.vk,
                            detached,
                            aad=aad,
                            policy=pol,
                            detached_payload=b"tampered-payload",
                        )
                    with self.assertRaises(MalformedHeaderError):
                        verify_signed_fault_hardened(
                            suite,
                            signer.vk,
                            detached,
                            aad=aad,
                            policy=pol,
                            detached_payload=None,
                        )

                    empty_detached = sign(
                        signer.sk_seed,
                        b"",
                        aad=aad,
                        detached=True,
                        sender_epoch=3,
                        suite=suite,
                        policy=pol,
                    )
                    self.assertEqual(
                        verify_signed_fault_hardened(
                            suite,
                            signer.vk,
                            empty_detached,
                            aad=aad,
                            policy=pol,
                            detached_payload=b"",
                        ),
                        b"",
                    )

                    # Empty sender_vk -> MalformedHeaderError (not NullPointerError)
                    with self.assertRaises(MalformedHeaderError):
                        verify_signed_fault_hardened(suite, b"", attached, aad=aad, policy=pol)

                    # Key epoch expiry & suite allowlist enforced
                    higher_epoch_pol = Policy(preset=pol.preset, min_key_epoch=4)
                    with self.assertRaises(KeyEpochExpiredError):
                        verify_signed_fault_hardened(
                            suite,
                            signer.vk,
                            attached,
                            aad=aad,
                            policy=higher_epoch_pol,
                        )

        # Cross-policy suite violation
        with sig_keygen(suite=Suite.INTEROP_XWING, key_epoch=1) as xw_signer:
            xw_env = sign(
                xw_signer.sk_seed,
                b"payload",
                aad=b"aad",
                sender_epoch=1,
                suite=Suite.INTEROP_XWING,
                policy=Policy.production_v1_compact(),
            )
            with self.assertRaises(PolicyViolationError):
                verify_signed_fault_hardened(
                    Suite.INTEROP_XWING,
                    xw_signer.vk,
                    xw_env,
                    aad=b"aad",
                    policy=Policy.production_v1_sovereign(),
                )


class TestProductionV1Client(unittest.TestCase):
    def test_accepts_production_v1_and_rejects_non_production_policies(self) -> None:
        self.assertEqual(
            PRODUCTION_V1_PRESETS,
            frozenset(
                {
                    PolicyPreset.PRODUCTION_V1_SOVEREIGN,
                    PolicyPreset.PRODUCTION_V1_COMPACT,
                    PolicyPreset.PRODUCTION_V1_ANY,
                }
            ),
        )

        default_client = ProductionV1Client()
        self.assertEqual(default_client.policy, Policy.production_v1_sovereign(min_key_epoch=1))
        self.assertEqual(default_client.default_suite, Suite.SOVEREIGN_MAX_FRODO)

        compact_client = ProductionV1Client(Policy.production_v1_compact(min_key_epoch=2))
        self.assertEqual(compact_client.default_suite, Suite.INTEROP_XWING)

        any_client = ProductionV1Client(Policy.production_v1_any(min_key_epoch=1))
        self.assertEqual(any_client.policy.preset, PolicyPreset.PRODUCTION_V1_ANY)

        for disallowed in (
            Policy.sovereign_max(),
            Policy.sovereign_max_non_lattice(),
            Policy.interop_xwing(),
            Policy.cnsa2_strict_opt_in(),
            Policy.sovereign_balanced_non_mrae(),
            Policy.sovereign_stream_hft(),
        ):
            with self.assertRaises(PolicyViolationError) as ctx_err:
                ProductionV1Client(disallowed)
            self.assertEqual(ctx_err.exception.status_code, StatusCode.POLICY_VIOLATION)

    def test_authenticated_roundtrip_across_production_v1_profiles(self) -> None:
        ctx = ExpectedContext.standard_object_v1(_object_entries(purpose="prod-v1-client"))
        matrix = [
            (
                Policy.production_v1_sovereign(min_key_epoch=2),
                Suite.SOVEREIGN_MAX_FRODO,
                Suite.INTEROP_XWING,
                "0x0102/sovereign",
            ),
            (
                Policy.production_v1_compact(min_key_epoch=2),
                Suite.INTEROP_XWING,
                Suite.SOVEREIGN_MAX_FRODO,
                "0x0201/compact",
            ),
        ]

        for pol, suite, disallowed_suite, label in matrix:
            with self.subTest(case=label):
                client = ProductionV1Client(pol)
                payload = f"prod-v1-payload-{label}".encode("utf-8")

                with client.kem_keygen() as recip, \
                     client.sig_keygen() as sender, \
                     ExpandedKemKey.from_keypair(recip) as recip_dk, \
                     PreparedSigKey.from_keypair(sender) as sender_prep:
                    self.assertEqual(recip.suite_id, suite)
                    self.assertEqual(recip.key_epoch, 2)

                    # Authenticated object + third-party receipt
                    auth_env = client.seal_authenticated_object(
                        recip.ek, sender_prep, payload, ctx
                    )
                    self.assertEqual(
                        client.open_authenticated_object(recip_dk, sender.vk, auth_env, ctx),
                        payload,
                    )
                    opened_pt, receipt = client.open_authenticated_object_with_receipt(
                        recip_dk, sender.vk, auth_env, ctx
                    )
                    self.assertEqual(opened_pt, payload)
                    client.verify_ste_receipt(sender.vk, recip.ek, opened_pt, ctx, receipt)

                    # 0x01 seal / open_envelope + 0x03 sign / verify / verify_signed_fault_hardened
                    sealed = client.seal(
                        recip.ek,
                        payload,
                        aad=b"prod-aad",
                        sender_sk_seed=sender.sk_seed,
                        sender_epoch=2,
                        require_sender_signature=True,
                    )
                    self.assertEqual(
                        client.open_envelope(
                            recip.sk_seed,
                            sealed,
                            aad=b"prod-aad",
                            recipient_epoch=2,
                            expected_sender_vk=sender.vk,
                            require_sender_signature=True,
                        ),
                        payload,
                    )
                    signed = client.sign(sender.sk_seed, payload, aad=b"sig-aad")
                    self.assertEqual(client.verify(sender.vk, signed, aad=b"sig-aad"), payload)
                    self.assertEqual(
                        client.verify_signed_fault_hardened(sender.vk, signed, aad=b"sig-aad"),
                        payload,
                    )

                    # 0x04 atomic stream roundtrip
                    ctx_aad = ctx.to_canonical_aad()
                    with StreamSealer(recip.ek, aad=ctx_aad, suite=suite, policy=pol) as sealer:
                        c0 = sealer.seal_chunk(payload, is_final=True)
                    with client.open_atomic_stream_expanded(recip_dk, ctx) as opener:
                        self.assertTrue(opener.push_chunk(c0))
                        self.assertEqual(opener.finish_and_commit(), payload)

                # Cross-suite attempt rejected by pinned policy
                with kem_keygen(suite=disallowed_suite, key_epoch=2) as wrong_recip:
                    with self.assertRaises(PolicyViolationError):
                        client.seal(wrong_recip.ek, payload, suite=disallowed_suite)


if __name__ == "__main__":
    unittest.main()
