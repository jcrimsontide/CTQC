"""Comprehensive test suite for the CTQC Python SDK."""

from __future__ import annotations

import array
import ctypes
import gc
import os
import struct
import threading
import unittest
import weakref
from pathlib import Path
from unittest import mock

import ctqc as ctai
from ctqc import (
    AuthenticationFailedError,
    BufferTooSmallError,
    CtaiError,
    EnvelopeType,
    ExpandedKemKey,
    FLAG_ATTACHED_SIG,
    FLAG_DETACHED_SIG,
    FLAG_NONE,
    InvalidArgumentError,
    InvalidKeyLengthError,
    KeyEpochExpiredError,
    MAX_MERKLE_AGGREGATE_BYTES,
    MAX_MERKLE_BATCH_LEAVES,
    MalformedHeaderError,
    MerkleBatch,
    POLICY_PRODUCTION_V1_ANY,
    POLICY_PRODUCTION_V1_COMPACT,
    POLICY_PRODUCTION_V1_SOVEREIGN,
    Policy,
    PolicyPreset,
    PolicyViolationError,
    PreparedSigKey,
    RecipientMode,
    SEED_BYTES,
    SESSION_KEY_PHASE_MAX,
    SESSION_KEY_PHASE_MIN,
    SessionChannel,
    SessionInfo,
    SessionPending,
    SessionPendingRekey,
    StatusCode,
    StreamOpener,
    StreamSealer,
    StreamStateViolationError,
    Suite,
    VerifiedMerkleRoot,
    expand_kem_key,
    inspect_header,
    kem_keygen,
    merkle_sign_batch_prepared,
    merkle_verify_header,
    multi_open,
    multi_open_expanded,
    multi_seal,
    multi_seal_prepared,
    open_batch_expanded,
    open_envelope,
    open_expanded,
    prepare_sig_key,
    seal,
    seal_prepared,
    session_accept_expanded,
    session_initiate,
    sig_keygen,
    sign,
    sign_prepared,
    status_message,
    verify,
    verify_batch,
    version,
)
from ctqc._ffi import (
    CTAI_ERR_BUFFER_TOO_SMALL,
    CTAI_MAX_MERKLE_AGGREGATE_BYTES,
    CTAI_MAX_MERKLE_BATCH_LEAVES,
    CTAI_SESSION_KEY_PHASE_MAX,
    CTAI_SESSION_KEY_PHASE_MIN,
    CArgScope,
    CtaiBuffer,
    CtaiByteSlice,
    CtaiExpandedKemKeyHandle,
    CtaiHeaderInfo,
    CtaiMerkleBatchHandle,
    CtaiMerkleVerifiedRootHandle,
    CtaiPolicy,
    CtaiPreparedSigKeyHandle,
    CtaiSessionChannelHandle,
    CtaiSessionPendingHandle,
    CtaiSessionPendingRekeyHandle,
    ExclusiveOutBuffer,
    _WipeableCBuffer,
    _copy_noncontiguous_memoryview,
    get_lib,
    load_library,
    to_c_bytes,
)


class TestMetadataAndDiscovery(unittest.TestCase):
    def test_version_status_and_abi_struct_sizes(self) -> None:
        ver = version()
        self.assertIsInstance(ver, str)
        self.assertGreater(len(ver), 0)

        msg_ok = status_message(StatusCode.OK)
        self.assertEqual(msg_ok, "ok")
        msg_auth = status_message(StatusCode.AUTHENTICATION_FAILED)
        self.assertIn("authentication", msg_auth.lower())

        # Verify exact C ABI struct sizes matching bindings/c/ctai.h
        self.assertEqual(ctypes.sizeof(CtaiPolicy), 12)
        self.assertEqual(ctypes.sizeof(CtaiHeaderInfo), 12)
        self.assertEqual(ctypes.sizeof(CtaiBuffer), 3 * ctypes.sizeof(ctypes.c_size_t))
        self.assertEqual(ctypes.sizeof(CtaiByteSlice), 2 * ctypes.sizeof(ctypes.c_size_t))

        # Verify PolicyPreset and public module exports match contract
        self.assertEqual(PolicyPreset.SOVEREIGN_MAX, 0)
        self.assertEqual(PolicyPreset.SOVEREIGN_MAX_NON_LATTICE, 1)
        self.assertEqual(PolicyPreset.INTEROP_XWING, 2)
        self.assertEqual(PolicyPreset.CNSA2_STRICT_OPT_IN, 3)
        self.assertEqual(PolicyPreset.SOVEREIGN_BALANCED_NON_MRAE, 4)
        self.assertEqual(PolicyPreset.SOVEREIGN_STREAM_HFT, 5)
        self.assertEqual(PolicyPreset.PRODUCTION_V1_SOVEREIGN, 6)
        self.assertEqual(PolicyPreset.PRODUCTION_V1_COMPACT, 7)
        self.assertEqual(PolicyPreset.PRODUCTION_V1_ANY, 8)
        self.assertEqual(POLICY_PRODUCTION_V1_SOVEREIGN, 6)
        self.assertEqual(POLICY_PRODUCTION_V1_COMPACT, 7)
        self.assertEqual(POLICY_PRODUCTION_V1_ANY, 8)
        self.assertEqual(Suite.SOVEREIGN_TURBO_MRAE, 0x0112)
        self.assertEqual(Suite.SOVEREIGN_TURBO_SW_MRAE, 0x0113)
        self.assertEqual(Suite.SOVEREIGN_STREAM_AEGIS, 0x0114)
        for symbol in ctai.__all__:
            self.assertTrue(hasattr(ctai, symbol), f"Missing exported symbol {symbol}")
        self.assertTrue(issubclass(AuthenticationFailedError, CtaiError))
        self.assertTrue(issubclass(PolicyViolationError, CtaiError))
        self.assertTrue(issubclass(KeyEpochExpiredError, CtaiError))
        self.assertTrue(issubclass(MalformedHeaderError, CtaiError))
        self.assertTrue(issubclass(InvalidKeyLengthError, CtaiError))
        self.assertTrue(issubclass(StreamStateViolationError, CtaiError))
        self.assertTrue(issubclass(ctai.EntropyFailureError, CtaiError))
        self.assertTrue(issubclass(ctai.FaultDetectedError, CtaiError))

    def test_ctai_ffi_lib_env_override_and_missing_error(self) -> None:
        repo_root = Path(__file__).resolve().parents[3]
        if os.name == "nt":
            lib_path = repo_root / "target" / "release" / "ctai_ffi.dll"
        elif os.uname().sysname == "Darwin":  # pragma: no cover
            lib_path = repo_root / "target" / "release" / "libctai_ffi.dylib"
        else:  # pragma: no cover
            lib_path = repo_root / "target" / "release" / "libctai_ffi.so"

        with mock.patch.dict(os.environ, {"CTAI_FFI_LIB": str(lib_path)}):
            loaded = load_library()
            self.assertEqual(loaded.ctai_version().decode("utf-8"), version())

        with mock.patch.dict(os.environ, {"CTAI_FFI_LIB": str(repo_root / "missing_ctai_lib.dll")}):
            with self.assertRaises(RuntimeError) as ctx:
                load_library()
            self.assertIn("cargo build --release -p ctai-ffi", str(ctx.exception))


class TestSingleRecipientAndPolicies(unittest.TestCase):
    SUITE_MATRIX = [
        (Suite.SOVEREIGN_MAX_FRODO, Policy.sovereign_max, "0x0102"),
        (Suite.SOVEREIGN_MAX_HQC, Policy.sovereign_max_non_lattice, "0x0101"),
        (Suite.SOVEREIGN_BALANCED, Policy.sovereign_balanced_non_mrae, "0x0103"),
        (Suite.INTEROP_XWING, Policy.interop_xwing, "0x0201"),
        (Suite.CNSA2_STRICT, Policy.cnsa2_strict_opt_in, "0x0301"),
    ]

    def test_all_five_suites_ste_tampered_aad_and_unsigned_downgrade(self) -> None:
        for suite, policy_factory, label in self.SUITE_MATRIX:
            with self.subTest(suite=label):
                pol_req_sig = policy_factory(min_key_epoch=3, require_sender_signature=True)
                pol_no_sig = policy_factory(min_key_epoch=3, require_sender_signature=False)

                bob = kem_keygen(suite=suite, key_epoch=3)
                alice = sig_keygen(suite=suite, key_epoch=3)
                eve = sig_keygen(suite=suite, key_epoch=3)

                self.assertEqual(len(bob.sk_seed), SEED_BYTES)
                self.assertEqual(len(alice.sk_seed), SEED_BYTES)

                plaintext = f"suite-{label}-confidential-payload".encode("utf-8")
                aad = f"aad-{label}".encode("utf-8")

                env = seal(
                    recipient_ek=bob.ek,
                    plaintext=plaintext,
                    aad=aad,
                    suite=suite,
                    policy=pol_req_sig,
                    sender_sk_seed=alice.sk_seed,
                    sender_epoch=3,
                )

                hdr = inspect_header(env)
                self.assertEqual(hdr.suite_id, suite)
                self.assertEqual(hdr.envelope_type, EnvelopeType.SINGLE_RECIP)
                self.assertEqual(hdr.flags, FLAG_ATTACHED_SIG)
                self.assertEqual(hdr.key_epoch, 3)

                opened = open_envelope(
                    recipient_sk_seed=bob.sk_seed,
                    envelope=env,
                    aad=aad,
                    recipient_epoch=3,
                    suite=suite,
                    policy=pol_req_sig,
                    expected_sender_vk=alice.vk,
                )
                self.assertEqual(opened, plaintext)

                # Tampered AAD must raise AuthenticationFailedError (-1)
                with self.assertRaises(AuthenticationFailedError) as err_ctx:
                    open_envelope(
                        recipient_sk_seed=bob.sk_seed,
                        envelope=env,
                        aad=b"tampered-aad",
                        recipient_epoch=3,
                        suite=suite,
                        policy=pol_req_sig,
                        expected_sender_vk=alice.vk,
                    )
                self.assertEqual(err_ctx.exception.status_code, StatusCode.AUTHENTICATION_FAILED)

                # Wrong expected_sender_vk must raise AuthenticationFailedError (-1)
                with self.assertRaises(AuthenticationFailedError):
                    open_envelope(
                        recipient_sk_seed=bob.sk_seed,
                        envelope=env,
                        aad=aad,
                        recipient_epoch=3,
                        suite=suite,
                        policy=pol_req_sig,
                        expected_sender_vk=eve.vk,
                    )

                # Empty expected_sender_vk=b"" must NOT silently skip signature check
                with self.assertRaises(MalformedHeaderError):
                    open_envelope(
                        recipient_sk_seed=bob.sk_seed,
                        envelope=env,
                        aad=aad,
                        recipient_epoch=3,
                        suite=suite,
                        policy=pol_no_sig,
                        expected_sender_vk=b"",
                    )

                # Unsigned downgrade rejected when signature is required or expected_sender_vk given
                unsigned_env = seal(
                    recipient_ek=bob.ek,
                    plaintext=plaintext,
                    aad=aad,
                    suite=suite,
                    policy=pol_no_sig,
                )
                unsigned_hdr = inspect_header(unsigned_env)
                self.assertEqual(unsigned_hdr.flags, FLAG_NONE)

                with self.assertRaises(PolicyViolationError) as pol_err:
                    open_envelope(
                        recipient_sk_seed=bob.sk_seed,
                        envelope=unsigned_env,
                        aad=aad,
                        recipient_epoch=3,
                        suite=suite,
                        policy=pol_req_sig,
                        expected_sender_vk=alice.vk,
                    )
                self.assertEqual(pol_err.exception.status_code, StatusCode.POLICY_VIOLATION)

                with self.assertRaises(PolicyViolationError):
                    open_envelope(
                        recipient_sk_seed=bob.sk_seed,
                        envelope=unsigned_env,
                        aad=aad,
                        recipient_epoch=3,
                        suite=suite,
                        policy=pol_no_sig,
                        expected_sender_vk=alice.vk,
                    )

    def test_empty_plaintext_aad_and_buffer_types(self) -> None:
        bob = kem_keygen(suite=Suite.INTEROP_XWING, key_epoch=1)
        pol = Policy.interop_xwing(min_key_epoch=1)

        env = seal(bob.ek, b"", aad=None, suite=Suite.INTEROP_XWING, policy=pol)
        opened = open_envelope(
            bob.sk_seed,
            memoryview(env),
            aad=b"",
            recipient_epoch=1,
            suite=Suite.INTEROP_XWING,
            policy=pol,
        )
        self.assertEqual(opened, b"")

        # Mutable bytearray plaintext & AAD
        msg_ba = bytearray(b"bytearray-payload-\x00-binary")
        aad_ba = bytearray(b"aad-bytearray")
        env2 = seal(bob.ek, msg_ba, aad=aad_ba, suite=Suite.INTEROP_XWING, policy=pol)
        opened2 = open_envelope(
            bob.sk_seed,
            env2,
            aad=memoryview(aad_ba),
            recipient_epoch=1,
            suite=Suite.INTEROP_XWING,
            policy=pol,
        )
        self.assertEqual(opened2, bytes(msg_ba))

    def test_policy_anti_downgrade_and_expired_key_epoch(self) -> None:
        default_pol = Policy.sovereign_max(min_key_epoch=1)
        for blocked_suite in (
            Suite.INTEROP_XWING,
            Suite.CNSA2_STRICT,
            Suite.SOVEREIGN_BALANCED,
        ):
            bob = kem_keygen(suite=blocked_suite, key_epoch=1)
            with self.assertRaises(PolicyViolationError):
                seal(bob.ek, b"blocked", suite=blocked_suite, policy=default_pol)

        # Non-lattice sovereign policy blocks interim 0x0102 FrodoKEM
        frodo_bob = kem_keygen(suite=Suite.SOVEREIGN_MAX_FRODO, key_epoch=1)
        with self.assertRaises(PolicyViolationError):
            seal(
                frodo_bob.ek,
                b"blocked",
                suite=Suite.SOVEREIGN_MAX_FRODO,
                policy=Policy.sovereign_max_non_lattice(),
            )

        # Expired key epoch rejected on seal & open
        retired = kem_keygen(suite=Suite.INTEROP_XWING, key_epoch=4)
        pol_epoch_5 = Policy.interop_xwing(min_key_epoch=5)
        with self.assertRaises(KeyEpochExpiredError) as seal_err:
            seal(
                retired.ek,
                b"old-epoch",
                suite=Suite.INTEROP_XWING,
                policy=pol_epoch_5,
            )
        self.assertEqual(seal_err.exception.status_code, StatusCode.KEY_EPOCH_EXPIRED)

        pol_epoch_4 = Policy.interop_xwing(min_key_epoch=4)
        env_epoch_4 = seal(
            retired.ek,
            b"epoch-4",
            suite=Suite.INTEROP_XWING,
            policy=pol_epoch_4,
        )
        with self.assertRaises(KeyEpochExpiredError) as open_err:
            open_envelope(
                retired.sk_seed,
                env_epoch_4,
                recipient_epoch=4,
                suite=Suite.INTEROP_XWING,
                policy=pol_epoch_5,
            )
        self.assertEqual(open_err.exception.status_code, StatusCode.KEY_EPOCH_EXPIRED)


class TestMultiRecipient(unittest.TestCase):
    def test_multi_recip_routing_hint_anonymous_outsider_and_cnsa_forbidden(self) -> None:
        suite = Suite.SOVEREIGN_MAX_FRODO
        pol = Policy.sovereign_max(min_key_epoch=2, require_sender_signature=True)

        alice = kem_keygen(suite=suite, key_epoch=2)
        bob = kem_keygen(suite=suite, key_epoch=2)
        charlie = kem_keygen(suite=suite, key_epoch=2)
        eve = kem_keygen(suite=suite, key_epoch=2)
        sender = sig_keygen(suite=suite, key_epoch=2)

        payload = b"multi-recipient-secret-directive"
        aad = b"multi:aad:v1"

        for mode in (RecipientMode.ROUTING_HINT, RecipientMode.ANONYMOUS):
            with self.subTest(mode=mode):
                env = multi_seal(
                    recipient_eks=[alice.ek, bob.ek, charlie.ek],
                    plaintext=payload,
                    aad=aad,
                    recipient_mode=mode,
                    suite=suite,
                    policy=pol,
                    sender_sk_seed=sender.sk_seed,
                    sender_epoch=2,
                )

                hdr = inspect_header(env)
                self.assertEqual(hdr.suite_id, suite)
                self.assertEqual(hdr.envelope_type, EnvelopeType.MULTI_RECIP)
                self.assertEqual(hdr.flags, FLAG_ATTACHED_SIG)
                self.assertEqual(hdr.key_epoch, 2)

                for recip in (alice, bob, charlie):
                    opened = multi_open(
                        recipient_sk_seed=recip.sk_seed,
                        envelope=env,
                        aad=aad,
                        recipient_epoch=2,
                        suite=suite,
                        policy=pol,
                        expected_sender_vk=sender.vk,
                    )
                    self.assertEqual(opened, payload)

                # Outsider Eve must be rejected with AuthenticationFailedError
                with self.assertRaises(AuthenticationFailedError):
                    multi_open(
                        recipient_sk_seed=eve.sk_seed,
                        envelope=env,
                        aad=aad,
                        recipient_epoch=2,
                        suite=suite,
                        policy=pol,
                        expected_sender_vk=sender.vk,
                    )

        # 0x0301 CNSA-2.0-Strict strictly forbids MultiRecip even under CNSA2_STRICT_OPT_IN
        cnsa_bob = kem_keygen(suite=Suite.CNSA2_STRICT, key_epoch=1)
        with self.assertRaises(PolicyViolationError):
            multi_seal(
                recipient_eks=[cnsa_bob.ek],
                plaintext=b"forbidden",
                recipient_mode=RecipientMode.ROUTING_HINT,
                suite=Suite.CNSA2_STRICT,
                policy=Policy.cnsa2_strict_opt_in(),
            )


class TestSignedEnvelopes(unittest.TestCase):
    def test_attached_and_detached_signatures_including_empty_payload(self) -> None:
        suite = Suite.INTEROP_XWING
        pol = Policy.interop_xwing(min_key_epoch=5)
        signer = sig_keygen(suite=suite, key_epoch=5)
        message = b"signed-software-manifest-v2"
        aad = b"channel:manifest"

        # Attached signature
        attached = sign(
            sender_sk_seed=signer.sk_seed,
            message=message,
            aad=aad,
            detached=False,
            sender_epoch=5,
            suite=suite,
            policy=pol,
        )
        att_hdr = inspect_header(attached)
        self.assertEqual(att_hdr.envelope_type, EnvelopeType.SIGNED)
        self.assertEqual(att_hdr.flags, FLAG_NONE)
        self.assertEqual(att_hdr.key_epoch, 5)

        recovered = verify(
            sender_vk=signer.vk,
            envelope=attached,
            aad=aad,
            suite=suite,
            policy=pol,
        )
        self.assertEqual(recovered, message)

        with self.assertRaises(AuthenticationFailedError):
            verify(
                sender_vk=signer.vk,
                envelope=attached,
                aad=b"wrong-aad",
                suite=suite,
                policy=pol,
            )

        with self.assertRaises(MalformedHeaderError):
            verify(
                sender_vk=signer.vk,
                envelope=attached,
                detached_msg=message,
                aad=aad,
                suite=suite,
                policy=pol,
            )

        # Detached signature
        detached = sign(
            sender_sk_seed=signer.sk_seed,
            message=message,
            aad=aad,
            detached=True,
            sender_epoch=5,
            suite=suite,
            policy=pol,
        )
        det_hdr = inspect_header(detached)
        self.assertEqual(det_hdr.envelope_type, EnvelopeType.SIGNED)
        self.assertEqual(det_hdr.flags, FLAG_DETACHED_SIG)

        det_out = verify(
            sender_vk=signer.vk,
            envelope=detached,
            detached_msg=message,
            aad=aad,
            suite=suite,
            policy=pol,
        )
        self.assertEqual(det_out, b"")

        with self.assertRaises(AuthenticationFailedError):
            verify(
                sender_vk=signer.vk,
                envelope=detached,
                detached_msg=b"tampered-bytes",
                aad=aad,
                suite=suite,
                policy=pol,
            )

        with self.assertRaises(MalformedHeaderError):
            verify(
                sender_vk=signer.vk,
                envelope=detached,
                detached_msg=None,
                aad=aad,
                suite=suite,
                policy=pol,
            )

        # Detached signature over empty 0-byte payload
        empty_detached = sign(
            sender_sk_seed=signer.sk_seed,
            message=b"",
            aad=aad,
            detached=True,
            sender_epoch=5,
            suite=suite,
            policy=pol,
        )
        empty_out = verify(
            sender_vk=signer.vk,
            envelope=empty_detached,
            detached_msg=b"",
            aad=aad,
            suite=suite,
            policy=pol,
        )
        self.assertEqual(empty_out, b"")


class TestStreamingAead(unittest.TestCase):
    def test_streaming_chunks_finish_reorder_replay_post_final_and_cleanup(self) -> None:
        for suite, pol in (
            (Suite.SOVEREIGN_MAX_FRODO, Policy.sovereign_max()),
            (Suite.CNSA2_STRICT, Policy.cnsa2_strict_opt_in()),
        ):
            with self.subTest(suite=hex(suite)):
                recip = kem_keygen(suite=suite, key_epoch=1)
                aad = b"stream:video-chunk-feed"

                with StreamSealer(recip.ek, aad=aad, suite=suite, policy=pol) as sealer:
                    c0 = sealer.seal_chunk(b"chunk-0|", is_final=False)
                    c1 = sealer.seal_chunk(b"chunk-1|", is_final=False)
                    c2 = sealer.seal_chunk(b"chunk-2-final", is_final=True)

                    c0_hdr = inspect_header(c0)
                    self.assertEqual(c0_hdr.suite_id, suite)
                    self.assertEqual(c0_hdr.envelope_type, EnvelopeType.STREAM_CHUNK)
                    self.assertEqual(c0_hdr.flags, FLAG_NONE)

                    # Post-final chunk sealing forbidden
                    with self.assertRaises(StreamStateViolationError):
                        sealer.seal_chunk(b"after-eof", is_final=True)

                # Closed sealer rejects seal_chunk and close() is idempotent
                sealer.close()
                with self.assertRaises(StreamStateViolationError):
                    sealer.seal_chunk(b"closed", is_final=True)

                # Happy path sequential open + finish()
                with StreamOpener(
                    recip.sk_seed,
                    aad=aad,
                    recipient_epoch=1,
                    suite=suite,
                    policy=pol,
                ) as opener:
                    out = opener.open_chunk(c0) + opener.open_chunk(c1) + opener.open_chunk(c2)
                    opener.finish()
                    self.assertEqual(out, b"chunk-0|chunk-1|chunk-2-final")

                # Closed opener rejects open_chunk/finish and close() is idempotent
                opener.close()
                with self.assertRaises(StreamStateViolationError):
                    opener.finish()

                # Premature finish() (silent truncation after chunk 0) rejected
                with StreamOpener(
                    recip.sk_seed,
                    aad=aad,
                    recipient_epoch=1,
                    suite=suite,
                    policy=pol,
                ) as trunc_opener:
                    trunc_opener.open_chunk(c0)
                    with self.assertRaises(StreamStateViolationError):
                        trunc_opener.finish()

                # Reorder (chunk 1 before chunk 0) and replay (chunk 0 twice) rejected
                with StreamOpener(
                    recip.sk_seed,
                    aad=aad,
                    recipient_epoch=1,
                    suite=suite,
                    policy=pol,
                ) as reorder_opener:
                    with self.assertRaises(StreamStateViolationError):
                        reorder_opener.open_chunk(c1)

                    reorder_opener.open_chunk(c0)
                    with self.assertRaises(StreamStateViolationError):
                        reorder_opener.open_chunk(c0)

                    # Tampered chunk fails authentication
                    tampered_c1 = bytearray(c1)
                    tampered_c1[-1] ^= 0x01
                    with self.assertRaises(AuthenticationFailedError):
                        reorder_opener.open_chunk(tampered_c1)

                # StreamChunk has no sender signature support -> require_sender_signature=True fails closed
                sig_pol = Policy(
                    preset=pol.preset,
                    min_key_epoch=1,
                    require_sender_signature=True,
                )
                with self.assertRaises(PolicyViolationError):
                    StreamSealer(recip.ek, aad=aad, suite=suite, policy=sig_pol)
                with self.assertRaises(PolicyViolationError):
                    StreamOpener(
                        recip.sk_seed,
                        aad=aad,
                        recipient_epoch=1,
                        suite=suite,
                        policy=sig_pol,
                    )

    def test_streaming_concurrent_access_and_close_thread_safety(self) -> None:
        suite = Suite.INTEROP_XWING
        pol = Policy.interop_xwing(min_key_epoch=1)
        recip = kem_keygen(suite=suite, key_epoch=1)
        aad = b"stream:concurrent"

        # 1. Concurrent seal_chunk() and close() on a shared StreamSealer
        sealer = StreamSealer(recip.ek, aad=aad, suite=suite, policy=pol)
        num_workers = 6
        start_barrier = threading.Barrier(num_workers + 1)
        sealer_errors: list[BaseException] = []
        sealed_count = 0
        count_lock = threading.Lock()

        def seal_worker(worker_id: int) -> None:
            nonlocal sealed_count
            try:
                start_barrier.wait(timeout=5)
                for step in range(8):
                    try:
                        chunk = sealer.seal_chunk(
                            f"w{worker_id}-{step}".encode("utf-8"),
                            is_final=False,
                        )
                        self.assertIsInstance(chunk, bytes)
                        with count_lock:
                            sealed_count += 1
                    except StreamStateViolationError:
                        pass
            except BaseException as exc:  # pragma: no cover
                sealer_errors.append(exc)

        def close_sealer_worker() -> None:
            try:
                start_barrier.wait(timeout=5)
                sealer.close()
                sealer.close()
            except BaseException as exc:  # pragma: no cover
                sealer_errors.append(exc)

        threads = [threading.Thread(target=seal_worker, args=(i,)) for i in range(num_workers)]
        threads.append(threading.Thread(target=close_sealer_worker))
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=10)
            self.assertFalse(t.is_alive())
        self.assertEqual(sealer_errors, [])
        self.assertGreaterEqual(sealed_count, 0)
        with self.assertRaises(StreamStateViolationError):
            sealer.seal_chunk(b"after-close", is_final=True)

        # 2. Concurrent open_chunk(), finish(), and close() on a shared StreamOpener
        with StreamSealer(recip.ek, aad=aad, suite=suite, policy=pol) as chunk_gen:
            chunks = [
                chunk_gen.seal_chunk(f"part-{i}".encode("utf-8"), is_final=(i == 5))
                for i in range(6)
            ]

        opener = StreamOpener(
            recip.sk_seed,
            aad=aad,
            recipient_epoch=1,
            suite=suite,
            policy=pol,
        )
        opener_barrier = threading.Barrier(len(chunks) + 2)
        opener_errors: list[BaseException] = []

        def open_worker(chunk: bytes) -> None:
            try:
                opener_barrier.wait(timeout=5)
                for _ in range(4):
                    try:
                        pt = opener.open_chunk(chunk)
                        self.assertIsInstance(pt, bytes)
                    except StreamStateViolationError:
                        pass
            except BaseException as exc:  # pragma: no cover
                opener_errors.append(exc)

        def finish_and_close_worker(do_finish: bool) -> None:
            try:
                opener_barrier.wait(timeout=5)
                if do_finish:
                    try:
                        opener.finish()
                    except StreamStateViolationError:
                        pass
                opener.close()
                opener.close()
            except BaseException as exc:  # pragma: no cover
                opener_errors.append(exc)

        opener_threads = [threading.Thread(target=open_worker, args=(c,)) for c in chunks]
        opener_threads.append(threading.Thread(target=finish_and_close_worker, args=(True,)))
        opener_threads.append(threading.Thread(target=finish_and_close_worker, args=(False,)))
        for t in opener_threads:
            t.start()
        for t in opener_threads:
            t.join(timeout=10)
            self.assertFalse(t.is_alive())
        self.assertEqual(opener_errors, [])
        with self.assertRaises(StreamStateViolationError):
            opener.finish()


class TestHeaderErrorsAndKeypairZeroization(unittest.TestCase):
    def test_malformed_headers_and_argument_validation(self) -> None:
        with self.assertRaises(MalformedHeaderError):
            inspect_header(b"\x01\x02\x03\x04")
        with self.assertRaises(MalformedHeaderError):
            inspect_header(b"\x00" * 32)
        with self.assertRaises(MalformedHeaderError):
            inspect_header(b"")

        bob = kem_keygen(suite=Suite.INTEROP_XWING, key_epoch=1)
        with self.assertRaises(InvalidKeyLengthError):
            open_envelope(
                b"too-short",
                b"env",
                suite=Suite.INTEROP_XWING,
                policy=Policy.interop_xwing(),
            )
        with self.assertRaises(InvalidArgumentError):
            kem_keygen(suite=0x9999)
        with self.assertRaises(InvalidArgumentError):
            kem_keygen(suite=0x10000)
        with self.assertRaises(InvalidArgumentError):
            seal(bob.ek, b"x", policy=Policy.interop_xwing(min_key_epoch=-1))
        with self.assertRaises(TypeError):
            seal(bob.ek, b"x", policy=Policy(preset=True))  # type: ignore[arg-type]
        with self.assertRaises(TypeError):
            seal(bob.ek, b"x", policy=Policy(min_key_epoch=False))  # type: ignore[arg-type]
        with self.assertRaises(TypeError):
            seal(bob.ek, "string-not-bytes")  # type: ignore[arg-type]

        # [Low] status_message validates signed 32-bit int32 range
        self.assertEqual(status_message(-(1 << 31)), "unknown status code")
        self.assertEqual(status_message((1 << 31) - 1), "unknown status code")
        with self.assertRaises(InvalidArgumentError):
            status_message(1 << 31)
        with self.assertRaises(InvalidArgumentError):
            status_message(-(1 << 31) - 1)
        with self.assertRaises(TypeError):
            status_message(True)

        # [Low] multi_seal early-rejects > 64 recipients before allocating buffers
        def exploding_eks():
            for _ in range(64):
                yield bob.ek
            yield bob.ek
            raise AssertionError("multi_seal should stop before consuming > 65 items")

        with self.assertRaises(MalformedHeaderError):
            multi_seal(exploding_eks(), b"too-many", suite=Suite.INTEROP_XWING, policy=Policy.interop_xwing())

        # Empty required keys / empty recipient list raise MalformedHeaderError (not NullPointerError)
        with self.assertRaises(MalformedHeaderError):
            multi_seal([], b"no-recips", suite=Suite.INTEROP_XWING, policy=Policy.interop_xwing())
        with self.assertRaises(MalformedHeaderError):
            seal(b"", b"empty-ek", suite=Suite.INTEROP_XWING, policy=Policy.interop_xwing())
        with self.assertRaises(MalformedHeaderError):
            verify(b"", b"env", suite=Suite.INTEROP_XWING, policy=Policy.interop_xwing())

    def test_keypair_zeroize_and_context_manager(self) -> None:
        bob = kem_keygen(suite=Suite.INTEROP_XWING, key_epoch=2)
        env = seal(bob.ek, b"secret", suite=Suite.INTEROP_XWING, policy=Policy.interop_xwing())
        with bob as kp:
            seed_ref = kp.sk_seed
            self.assertIsInstance(seed_ref, bytearray)
            self.assertEqual(len(seed_ref), SEED_BYTES)
            self.assertFalse(kp.zeroized)
            self.assertTrue(any(b != 0 for b in seed_ref))
            self.assertNotIn(seed_ref.hex(), repr(kp))

        self.assertTrue(kp.zeroized)
        self.assertEqual(len(seed_ref), SEED_BYTES)
        self.assertEqual(seed_ref, bytearray(SEED_BYTES))
        with self.assertRaisesRegex(RuntimeError, "zeroized"):
            _ = kp.sk_seed
        with self.assertRaisesRegex(RuntimeError, "zeroized"):
            open_envelope(
                kp.sk_seed,
                env,
                recipient_epoch=2,
                suite=Suite.INTEROP_XWING,
                policy=Policy.interop_xwing(),
            )
        # Idempotent zeroize/close
        kp.zeroize()
        kp.close()
        self.assertTrue(kp.zeroized)
        self.assertEqual(seed_ref, bytearray(SEED_BYTES))

        # SigKeypair zeroizes even if an exception is raised inside `with`
        with self.assertRaises(RuntimeError):
            with sig_keygen(suite=Suite.INTEROP_XWING, key_epoch=2) as skp:
                sig_seed_ref = skp.sk_seed
                self.assertIsInstance(sig_seed_ref, bytearray)
                self.assertEqual(len(sig_seed_ref), SEED_BYTES)
                self.assertFalse(skp.zeroized)
                raise RuntimeError("boom")

        self.assertTrue(skp.zeroized)
        self.assertEqual(sig_seed_ref, bytearray(SEED_BYTES))
        with self.assertRaisesRegex(RuntimeError, "zeroized"):
            _ = skp.sk_seed
        with self.assertRaisesRegex(RuntimeError, "zeroized"):
            sign(skp.sk_seed, b"msg", sender_epoch=2, suite=Suite.INTEROP_XWING, policy=Policy.interop_xwing())

        # __del__ safety fallback wipes sk_seed if caller omits close() / with
        unclosed = kem_keygen(suite=Suite.INTEROP_XWING, key_epoch=1)
        unclosed_seed_ref = unclosed.sk_seed
        self.assertTrue(any(b != 0 for b in unclosed_seed_ref))
        del unclosed
        gc.collect()
        self.assertEqual(unclosed_seed_ref, bytearray(SEED_BYTES))

    def test_mutable_and_noncontiguous_buffer_isolation_and_memset_wipe(self) -> None:
        # 1. bytearray copy isolation and deterministic memset wipe in CArgScope
        secret_ba = bytearray(b"sensitive-key-material-64-bytes-long-padding-for-isolation-test!")
        with CArgScope() as scope:
            ptr, length, keepalive = to_c_bytes(secret_ba, name="secret_ba")
            scope.track(keepalive)
            self.assertIsInstance(keepalive, _WipeableCBuffer)
            self.assertEqual(length, len(secret_ba))

            # Mutating source bytearray after to_c_bytes MUST NOT affect the C buffer (no GIL race)
            original_copy = bytes(secret_ba)
            secret_ba[:] = b"X" * len(secret_ba)
            self.assertEqual(ctypes.string_at(ptr, length), original_copy)

        # After CArgScope exit (even on normal/error exit), temporary C buffer is wiped to 0
        self.assertEqual(bytes(keepalive.buf), b"\x00" * length)

        # 2. memoryview readonly + non-contiguous slicing + typed array roundtrip (no .tobytes())
        bob = kem_keygen(suite=Suite.INTEROP_XWING, key_epoch=1)
        pol = Policy.interop_xwing(min_key_epoch=1)
        raw_msg = bytearray(b"aXbXcXdXeXfXgXhX")
        strided_mv = memoryview(raw_msg)[::2]
        ro_seed_mv = memoryview(bob.sk_seed).toreadonly()

        env = seal(bob.ek, strided_mv, aad=memoryview(b"123456")[1::2], suite=Suite.INTEROP_XWING, policy=pol)
        opened = open_envelope(
            ro_seed_mv,
            memoryview(env).toreadonly(),
            aad=b"246",
            recipient_epoch=1,
            suite=Suite.INTEROP_XWING,
            policy=pol,
        )
        self.assertEqual(opened, b"abcdefgh")

        # Multi-item / non-'B' format memoryview copy works without .tobytes()
        u16_arr = array.array("H", [0x1122, 0x3344, 0x5566, 0x7788])
        u16_strided = memoryview(u16_arr)[::2]
        with CArgScope() as scope:
            u16_ptr, u16_len, u16_ka = to_c_bytes(u16_strided, name="u16_strided")
            scope.track(u16_ka)
            self.assertEqual(ctypes.string_at(u16_ptr, u16_len), array.array("H", [0x1122, 0x5566]).tobytes())
        self.assertEqual(bytes(u16_ka.buf), b"\x00" * u16_len)

    def test_keygen_sk_seed_has_no_lingering_export_locks(self) -> None:
        was_enabled = gc.isenabled()
        gc.collect()
        gc.disable()
        try:
            kem_kp = kem_keygen(suite=Suite.INTEROP_XWING, key_epoch=1)
            sig_kp = sig_keygen(suite=Suite.INTEROP_XWING, key_epoch=1)
            self.assertEqual(len(kem_kp.sk_seed), SEED_BYTES)
            self.assertEqual(len(sig_kp.sk_seed), SEED_BYTES)

            # Resizing and clearing sk_seed without cyclic GC must not raise BufferError
            kem_kp.sk_seed.extend(b"")
            kem_kp.sk_seed.extend(b"\x00")
            kem_kp.sk_seed.clear()
            self.assertEqual(len(kem_kp.sk_seed), 0)

            sig_kp.sk_seed.extend(b"")
            sig_kp.sk_seed.extend(b"\x00")
            sig_kp.sk_seed.clear()
            self.assertEqual(len(sig_kp.sk_seed), 0)
        finally:
            if was_enabled:
                gc.enable()

    def test_to_c_bytes_creates_zero_cyclic_references(self) -> None:
        was_enabled = gc.isenabled()
        gc.collect()
        gc.disable()
        try:
            # Pin the 64-byte array class so CPython's dynamic type cache is excluded from counts.
            _pinned_array_type = ctypes.c_uint8 * SEED_BYTES
            gc.collect()

            mutable_cases = [
                ("bytearray", bytearray(b"S" * SEED_BYTES)),
                ("contiguous-memoryview", memoryview(bytearray(b"C" * SEED_BYTES))),
                ("strided-memoryview", memoryview(bytearray(b"N" * (SEED_BYTES * 2)))[::2]),
            ]
            for label, buf_input in mutable_cases:
                with self.subTest(input_kind=label):
                    with CArgScope() as scope:
                        ptr, length, keepalive = to_c_bytes(buf_input, name=label)
                        scope.track(keepalive)
                        self.assertIsInstance(keepalive, _WipeableCBuffer)
                        self.assertEqual(length, SEED_BYTES)
                        self.assertIsNone(keepalive.buf._objects)
                        self.assertIsNone(ptr._objects)
                        buf_weakref = weakref.ref(keepalive.buf)
                        del ptr, keepalive

                    # Scope exit must release the C buffer immediately without cyclic GC
                    self.assertIsNone(buf_weakref())
                    self.assertEqual(gc.collect(), 0)
            del _pinned_array_type
        finally:
            if was_enabled:
                gc.enable()

    def test_copy_noncontiguous_memoryview_wipes_partial_buffer_on_error(self) -> None:
        u16_arr = array.array("H", [0x1122, 0x3344, 0x5566, 0x7788])
        u16_strided = memoryview(u16_arr)[::2]
        real_pack_into = struct.pack_into
        captured_buf: list[object] = []
        calls = 0

        def failing_pack_into(fmt: str, buffer: object, offset: int, *values: object) -> None:
            nonlocal calls
            calls += 1
            if calls == 1:
                captured_buf.append(buffer)
                real_pack_into(fmt, buffer, offset, *values)
                # Confirm sensitive data was actually written before the failure
                self.assertTrue(any(b != 0 for b in bytes(buffer)))  # type: ignore[arg-type]
                return
            raise RuntimeError("injected pack_into failure")

        with mock.patch("ctqc._ffi.struct.pack_into", side_effect=failing_pack_into):
            with self.assertRaisesRegex(RuntimeError, "injected pack_into failure"):
                _copy_noncontiguous_memoryview(u16_strided)

        self.assertEqual(len(captured_buf), 1)
        self.assertEqual(bytes(captured_buf[0]), b"\x00" * u16_strided.nbytes)  # type: ignore[arg-type]


class TestCachedKeyHandles(unittest.TestCase):
    def test_status_buffer_too_small_and_ffi_signatures(self) -> None:
        self.assertEqual(CTAI_ERR_BUFFER_TOO_SMALL, -12)
        self.assertEqual(StatusCode.BUFFER_TOO_SMALL, -12)
        self.assertTrue(issubclass(BufferTooSmallError, CtaiError))
        self.assertIn("buffer", status_message(StatusCode.BUFFER_TOO_SMALL).lower())
        self.assertTrue(issubclass(CtaiExpandedKemKeyHandle, ctypes.Structure))
        self.assertTrue(issubclass(CtaiPreparedSigKeyHandle, ctypes.Structure))

        lib = get_lib()
        expected_symbols = [
            "ctai_kem_key_expand",
            "ctai_kem_key_expand_cached_matrix_a",
            "ctai_kem_key_free",
            "ctai_sig_key_prepare",
            "ctai_sig_key_free",
            "ctai_open_expanded",
            "ctai_multi_open_expanded",
            "ctai_stream_opener_new_expanded",
            "ctai_seal_prepared",
            "ctai_multi_seal_prepared",
            "ctai_sign_prepared",
            "ctai_stream_sealer_seal_chunk_into",
            "ctai_stream_opener_open_chunk_into",
            "ctai_open_batch_expanded",
            "ctai_verify_batch",
        ]
        for sym in expected_symbols:
            fn = getattr(lib, sym)
            self.assertIsNotNone(fn.argtypes, f"{sym}.argtypes was not configured")

    def test_expanded_kem_key_single_and_multi_open_with_cached_matrix_a(self) -> None:
        cases = [
            (Suite.SOVEREIGN_MAX_FRODO, Policy.sovereign_max, False, "0x0102-default"),
            (Suite.SOVEREIGN_MAX_FRODO, Policy.sovereign_max, True, "0x0102-cached-matrix-a"),
            (Suite.INTEROP_XWING, Policy.interop_xwing, False, "0x0201-default"),
            (Suite.INTEROP_XWING, Policy.interop_xwing, True, "0x0201-cached-flag"),
        ]
        for suite, pol_factory, cache_a, label in cases:
            with self.subTest(case=label):
                pol_sig = pol_factory(min_key_epoch=4, require_sender_signature=True)
                pol_nosig = pol_factory(min_key_epoch=4, require_sender_signature=False)
                bob = kem_keygen(suite=suite, key_epoch=4)
                charlie = kem_keygen(suite=suite, key_epoch=4)
                eve_kem = kem_keygen(suite=suite, key_epoch=4)
                alice = sig_keygen(suite=suite, key_epoch=4)
                eve_sig = sig_keygen(suite=suite, key_epoch=4)

                pt = f"expanded-payload-{label}".encode("utf-8")
                aad = f"aad-{label}".encode("utf-8")

                env = seal(
                    bob.ek,
                    pt,
                    aad=aad,
                    suite=suite,
                    policy=pol_sig,
                    sender_sk_seed=alice.sk_seed,
                    sender_epoch=4,
                )

                # Test both factory expand_kem_key and ExpandedKemKey.from_keypair
                with ctai.expand_kem_key(suite, bob.sk_seed, 4, cache_matrix_a=cache_a) as bob_exp:
                    self.assertEqual(bob_exp.suite_id, suite)
                    self.assertEqual(bob_exp.key_epoch, 4)
                    self.assertEqual(bob_exp.cache_matrix_a, cache_a)
                    self.assertFalse(bob_exp.closed)
                    self.assertNotIn(bob.sk_seed.hex(), repr(bob_exp))

                    opened = ctai.open_expanded(
                        bob_exp,
                        env,
                        aad=aad,
                        policy=pol_sig,
                        expected_sender_vk=alice.vk,
                    )
                    self.assertEqual(opened, pt)

                    # Tampered AAD and wrong sender VK rejected
                    with self.assertRaises(AuthenticationFailedError):
                        ctai.open_expanded(
                            bob_exp,
                            env,
                            aad=b"wrong-aad",
                            policy=pol_sig,
                            expected_sender_vk=alice.vk,
                        )
                    with self.assertRaises(AuthenticationFailedError):
                        ctai.open_expanded(
                            bob_exp,
                            env,
                            aad=aad,
                            policy=pol_sig,
                            expected_sender_vk=eve_sig.vk,
                        )
                    with self.assertRaises(MalformedHeaderError):
                        ctai.open_expanded(
                            bob_exp,
                            env,
                            aad=aad,
                            policy=pol_nosig,
                            expected_sender_vk=b"",
                        )

                    # Multi-recipient ROUTING_HINT and ANONYMOUS with multi_open_expanded
                    for mode in (RecipientMode.ROUTING_HINT, RecipientMode.ANONYMOUS):
                        menv = multi_seal(
                            [bob.ek, charlie.ek],
                            pt,
                            aad=aad,
                            recipient_mode=mode,
                            suite=suite,
                            policy=pol_sig,
                            sender_sk_seed=alice.sk_seed,
                            sender_epoch=4,
                        )
                        self.assertEqual(
                            ctai.multi_open_expanded(
                                bob_exp,
                                menv,
                                aad=aad,
                                policy=pol_sig,
                                expected_sender_vk=alice.vk,
                            ),
                            pt,
                        )
                        with ctai.ExpandedKemKey.from_keypair(eve_kem, cache_matrix_a=cache_a) as eve_exp:
                            with self.assertRaises(AuthenticationFailedError):
                                ctai.multi_open_expanded(
                                    eve_exp,
                                    menv,
                                    aad=aad,
                                    policy=pol_sig,
                                    expected_sender_vk=alice.vk,
                                )

                # Closed handle is idempotent and raises RuntimeError on subsequent use
                self.assertTrue(bob_exp.closed)
                bob_exp.close()
                with self.assertRaises(RuntimeError):
                    ctai.open_expanded(bob_exp, env, aad=aad, policy=pol_sig, expected_sender_vk=alice.vk)

    def test_prepared_sig_key_seal_multi_seal_and_sign(self) -> None:
        suite = Suite.SOVEREIGN_MAX_FRODO
        pol = Policy.sovereign_max(min_key_epoch=2, require_sender_signature=True)
        pol_sign = Policy.sovereign_max(min_key_epoch=2)

        bob = kem_keygen(suite=suite, key_epoch=2)
        charlie = kem_keygen(suite=suite, key_epoch=2)
        alice = sig_keygen(suite=suite, key_epoch=2)

        with ctai.PreparedSigKey.from_keypair(alice) as alice_prep, \
             ctai.ExpandedKemKey.from_keypair(bob, cache_matrix_a=True) as bob_exp, \
             ctai.ExpandedKemKey.from_keypair(charlie) as charlie_exp:
            self.assertEqual(alice_prep.suite_id, suite)
            self.assertEqual(alice_prep.key_epoch, 2)
            self.assertFalse(alice_prep.closed)
            self.assertNotIn(alice.sk_seed.hex(), repr(alice_prep))

            # 0x01 SingleRecip seal_prepared
            pt = b"prepared-sig-single-payload"
            aad = b"prepared-aad"
            env = ctai.seal_prepared(alice_prep, bob.ek, pt, aad=aad, policy=pol)
            hdr = inspect_header(env)
            self.assertEqual(hdr.envelope_type, EnvelopeType.SINGLE_RECIP)
            self.assertEqual(hdr.flags, FLAG_ATTACHED_SIG)
            self.assertEqual(
                open_envelope(
                    bob.sk_seed,
                    env,
                    aad=aad,
                    recipient_epoch=2,
                    suite=suite,
                    policy=pol,
                    expected_sender_vk=alice.vk,
                ),
                pt,
            )
            self.assertEqual(
                ctai.open_expanded(bob_exp, env, aad=aad, policy=pol, expected_sender_vk=alice.vk),
                pt,
            )

            # 0x02 MultiRecip multi_seal_prepared (ROUTING_HINT and ANONYMOUS)
            for mode in (RecipientMode.ROUTING_HINT, RecipientMode.ANONYMOUS):
                menv = ctai.multi_seal_prepared(
                    alice_prep,
                    [bob.ek, charlie.ek],
                    pt,
                    aad=aad,
                    recipient_mode=mode,
                    policy=pol,
                )
                self.assertEqual(
                    ctai.multi_open_expanded(bob_exp, menv, aad=aad, policy=pol, expected_sender_vk=alice.vk),
                    pt,
                )
                self.assertEqual(
                    ctai.multi_open_expanded(charlie_exp, menv, aad=aad, policy=pol, expected_sender_vk=alice.vk),
                    pt,
                )

            # Empty recipients & >64 recipients rejected cleanly
            with self.assertRaises(MalformedHeaderError):
                ctai.multi_seal_prepared(alice_prep, [], pt, aad=aad, policy=pol)
            with self.assertRaises(MalformedHeaderError):
                ctai.multi_seal_prepared(alice_prep, [bob.ek] * 65, pt, aad=aad, policy=pol)
            with self.assertRaises(MalformedHeaderError):
                ctai.seal_prepared(alice_prep, b"", pt, aad=aad, policy=pol)

            # 0x03 Signed sign_prepared (attached, detached, and empty detached)
            msg = b"prepared-signed-manifest"
            att = ctai.sign_prepared(alice_prep, msg, aad=aad, detached=False, policy=pol_sign)
            self.assertEqual(
                verify(alice.vk, att, aad=aad, suite=suite, policy=pol_sign),
                msg,
            )
            det = ctai.sign_prepared(alice_prep, msg, aad=aad, detached=True, policy=pol_sign)
            self.assertEqual(
                verify(alice.vk, det, detached_msg=msg, aad=aad, suite=suite, policy=pol_sign),
                b"",
            )
            empty_det = ctai.sign_prepared(alice_prep, b"", aad=aad, detached=True, policy=pol_sign)
            self.assertEqual(
                verify(alice.vk, empty_det, detached_msg=b"", aad=aad, suite=suite, policy=pol_sign),
                b"",
            )

        # Closed PreparedSigKey rejects calls & idempotent close
        self.assertTrue(alice_prep.closed)
        alice_prep.close()
        with self.assertRaises(RuntimeError):
            ctai.sign_prepared(alice_prep, b"after-close", policy=pol_sign)

        # prepare_sig_key factory + CNSA2 MultiRecip policy rejection
        cnsa_sig = sig_keygen(suite=Suite.CNSA2_STRICT, key_epoch=1)
        cnsa_bob = kem_keygen(suite=Suite.CNSA2_STRICT, key_epoch=1)
        with ctai.prepare_sig_key(Suite.CNSA2_STRICT, cnsa_sig.sk_seed, 1) as cnsa_prep:
            with self.assertRaises(PolicyViolationError):
                ctai.multi_seal_prepared(
                    cnsa_prep,
                    [cnsa_bob.ek],
                    b"forbidden",
                    policy=Policy.cnsa2_strict_opt_in(),
                )

    def test_key_handle_validation_zeroized_keypair_gc_and_concurrency(self) -> None:
        suite = Suite.INTEROP_XWING
        pol = Policy.interop_xwing(min_key_epoch=1)
        bob = kem_keygen(suite=suite, key_epoch=1)
        alice = sig_keygen(suite=suite, key_epoch=1)

        with self.assertRaises(InvalidKeyLengthError):
            ctai.expand_kem_key(suite, b"short", 1)
        with self.assertRaises(InvalidKeyLengthError):
            ctai.prepare_sig_key(suite, b"short", 1)
        with self.assertRaises(InvalidArgumentError):
            ctai.expand_kem_key(0x9999, bob.sk_seed, 1)
        with self.assertRaises(TypeError):
            ctai.ExpandedKemKey.from_keypair(alice)  # type: ignore[arg-type]
        with self.assertRaises(TypeError):
            ctai.PreparedSigKey.from_keypair(bob)  # type: ignore[arg-type]
        with self.assertRaises(TypeError):
            ctai.open_expanded(bob, b"env")  # type: ignore[arg-type]
        with self.assertRaises(TypeError):
            ctai.sign_prepared(alice, b"msg")  # type: ignore[arg-type]

        # Zeroized keypair cannot be expanded/prepared
        bob_zero = kem_keygen(suite=suite, key_epoch=1)
        bob_zero.zeroize()
        with self.assertRaisesRegex(RuntimeError, "zeroized"):
            ctai.ExpandedKemKey.from_keypair(bob_zero)

        alice_zero = sig_keygen(suite=suite, key_epoch=1)
        alice_zero.zeroize()
        with self.assertRaisesRegex(RuntimeError, "zeroized"):
            ctai.PreparedSigKey.from_keypair(alice_zero)

        # __del__ cleanup fallback works safely without raising
        temp_kem = ctai.ExpandedKemKey.from_keypair(bob)
        temp_sig = ctai.PreparedSigKey.from_keypair(alice)
        del temp_kem, temp_sig
        gc.collect()

        # Concurrent multi-threaded open_expanded + close() and sign_prepared + close()
        env = seal(bob.ek, b"concurrent-open", suite=suite, policy=pol)
        exp = ctai.ExpandedKemKey.from_keypair(bob)
        prep = ctai.PreparedSigKey.from_keypair(alice)
        barrier = threading.Barrier(7)
        errors: list[BaseException] = []

        def open_worker() -> None:
            try:
                barrier.wait(timeout=5)
                for _ in range(8):
                    try:
                        self.assertEqual(ctai.open_expanded(exp, env, policy=pol), b"concurrent-open")
                    except RuntimeError:
                        pass
            except BaseException as exc:  # pragma: no cover
                errors.append(exc)

        def sign_worker() -> None:
            try:
                barrier.wait(timeout=5)
                for _ in range(8):
                    try:
                        sig_env = ctai.sign_prepared(prep, b"concurrent-sign", policy=pol)
                        self.assertGreater(len(sig_env), 0)
                    except RuntimeError:
                        pass
            except BaseException as exc:  # pragma: no cover
                errors.append(exc)

        def closer() -> None:
            try:
                barrier.wait(timeout=5)
                exp.close()
                prep.close()
                exp.close()
                prep.close()
            except BaseException as exc:  # pragma: no cover
                errors.append(exc)

        threads = [
            *[threading.Thread(target=open_worker) for _ in range(3)],
            *[threading.Thread(target=sign_worker) for _ in range(3)],
            threading.Thread(target=closer),
        ]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=10)
            self.assertFalse(t.is_alive())
        self.assertEqual(errors, [])
        self.assertTrue(exp.closed)
        self.assertTrue(prep.closed)


class TestExpandedAndCallerBufferStreaming(unittest.TestCase):
    def test_stream_opener_from_expanded_survives_closing_key_before_chunk_zero(self) -> None:
        suite = Suite.SOVEREIGN_MAX_FRODO
        pol = Policy.sovereign_max(min_key_epoch=3)
        recip = kem_keygen(suite=suite, key_epoch=3)
        aad = b"stream:expanded-arc-lifetime"

        with StreamSealer(recip.ek, aad=aad, suite=suite, policy=pol) as sealer:
            c0 = sealer.seal_chunk(b"first-chunk|", is_final=False)
            c1 = sealer.seal_chunk(b"second-chunk|", is_final=False)
            c2 = sealer.seal_chunk(b"final-chunk", is_final=True)

        exp = ctai.ExpandedKemKey.from_keypair(recip, cache_matrix_a=True)
        with StreamOpener.from_expanded(exp, pol, aad=aad) as opener:
            # Close ExpandedKemKey BEFORE opening chunk 0 — native Arc must keep it alive!
            exp.close()
            self.assertTrue(exp.closed)
            gc.collect()

            pt = opener.open_chunk(c0) + opener.open_chunk(c1) + opener.open_chunk(c2)
            opener.finish()
            self.assertEqual(pt, b"first-chunk|second-chunk|final-chunk")

        # Using a closed ExpandedKemKey to construct StreamOpener.from_expanded raises RuntimeError
        with self.assertRaises(RuntimeError):
            StreamOpener.from_expanded(exp, pol, aad=aad)

        # StreamChunk rejects require_sender_signature=True via from_expanded too
        with ctai.ExpandedKemKey.from_keypair(recip) as live_exp:
            with self.assertRaises(PolicyViolationError):
                StreamOpener.from_expanded(
                    live_exp,
                    Policy.sovereign_max(min_key_epoch=3, require_sender_signature=True),
                    aad=aad,
                )

    def test_stream_opener_from_expanded_frees_native_handle_on_post_init_errors(self) -> None:
        suite = Suite.INTEROP_XWING
        pol = Policy.interop_xwing(min_key_epoch=1)
        recip = kem_keygen(suite=suite, key_epoch=1)
        lib = get_lib()
        real_free = lib.ctai_stream_opener_free

        with ExpandedKemKey.from_keypair(recip) as exp:
            # 1. Exception raised by _release_handle() after native opener allocation succeeds
            free_calls = 0

            def counting_free(handle: object) -> None:
                nonlocal free_calls
                free_calls += 1
                real_free(handle)

            real_release = exp._release_handle

            def failing_release() -> None:
                real_release()
                raise RuntimeError("injected _release_handle failure")

            with mock.patch.object(lib, "ctai_stream_opener_free", side_effect=counting_free), \
                 mock.patch.object(exp, "_release_handle", side_effect=failing_release):
                with self.assertRaisesRegex(RuntimeError, "injected _release_handle failure"):
                    StreamOpener.from_expanded(exp, pol, aad=b"err-path-release")
            self.assertEqual(free_calls, 1)

            # 2. Exception raised by cls.__new__(cls) after native opener allocation succeeds
            class FailingNewStreamOpener(StreamOpener):
                def __new__(cls, *args: object, **kwargs: object) -> StreamOpener:
                    raise RuntimeError("injected __new__ failure")

            free_calls = 0
            with mock.patch.object(lib, "ctai_stream_opener_free", side_effect=counting_free):
                with self.assertRaisesRegex(RuntimeError, "injected __new__ failure"):
                    FailingNewStreamOpener.from_expanded(exp, pol, aad=b"err-path-new")
            self.assertEqual(free_calls, 1)

    def test_seal_chunk_into_and_open_chunk_into_bytearray_memoryview_and_buffer_too_small(self) -> None:
        suite = Suite.INTEROP_XWING
        pol = Policy.interop_xwing(min_key_epoch=1)
        recip = kem_keygen(suite=suite, key_epoch=1)
        aad = b"stream:zero-copy-into"

        parts = [b"chunk-zero-payload", b"", b"final-chunk-payload-12345"]
        chunks: list[bytes] = []

        with StreamSealer(recip.ek, aad=aad, suite=suite, policy=pol) as sealer:
            # 1. Probe exact required length via bytearray(0), then resize IN-PLACE inside except!
            seal_buf = bytearray(0)
            with self.assertRaises(ctai.BufferTooSmallError) as err_ctx:
                sealer.seal_chunk_into(parts[0], seal_buf, is_final=False)
            self.assertEqual(err_ctx.exception.status_code, StatusCode.BUFFER_TOO_SMALL)
            required0 = err_ctx.exception.required_len
            self.assertIsNotNone(required0)
            assert required0 is not None
            self.assertGreater(required0, len(parts[0]))

            # Off-by-one undersized buffer also raises BufferTooSmallError without advancing state
            small_buf = bytearray(required0 - 1)
            with self.assertRaises(ctai.BufferTooSmallError) as err_ctx2:
                sealer.seal_chunk_into(parts[0], small_buf, is_final=False)
            self.assertEqual(err_ctx2.exception.required_len, required0)

            # In-place resize inside except confirms zero lingering ctypes buffer exports
            try:
                sealer.seal_chunk_into(parts[0], seal_buf, is_final=False)
                self.fail("Expected BufferTooSmallError")
            except ctai.BufferTooSmallError as exc:
                assert exc.required_len is not None
                seal_buf.extend(bytes(exc.required_len - len(seal_buf)))
            n0 = sealer.seal_chunk_into(parts[0], seal_buf, is_final=False)
            self.assertEqual(n0, required0)
            chunks.append(bytes(seal_buf[:n0]))

            # 2. Seal empty 0-byte chunk into a sliced writable memoryview with sentinel guard bytes
            padded = bytearray(b"\xAA" * 4096)
            mv_slice = memoryview(padded)[16:2048]
            n1 = sealer.seal_chunk_into(parts[1], mv_slice, is_final=False)
            self.assertGreater(n1, 0)
            # Guard bytes outside slice and past written length remain untouched
            self.assertEqual(padded[:16], b"\xAA" * 16)
            self.assertEqual(padded[16 + n1 : 32 + n1], b"\xAA" * 16)
            chunks.append(bytes(mv_slice[:n1]))
            mv_slice.release()

            # 3. Seal final chunk into bytearray (also test post-final rejection)
            final_buf = bytearray(4096)
            n2 = sealer.seal_chunk_into(parts[2], final_buf, is_final=True)
            chunks.append(bytes(final_buf[:n2]))
            with self.assertRaises(StreamStateViolationError):
                sealer.seal_chunk_into(b"after-final", final_buf, is_final=True)

            # Read-only / non-contiguous out_buf validation
            with self.assertRaises(TypeError):
                sealer.seal_chunk_into(b"x", b"readonly", is_final=True)  # type: ignore[arg-type]
            with self.assertRaises(TypeError):
                sealer.seal_chunk_into(b"x", memoryview(b"readonly"), is_final=True)
            with self.assertRaises(TypeError):
                sealer.seal_chunk_into(b"x", memoryview(b""), is_final=True)
            with self.assertRaises(ValueError):
                sealer.seal_chunk_into(b"x", memoryview(bytearray(32))[::2], is_final=True)

        # Closed sealer rejects seal_chunk_into
        with self.assertRaises(StreamStateViolationError):
            sealer.seal_chunk_into(b"closed", bytearray(128), is_final=True)

        # Now open all chunks using StreamOpener.from_expanded + open_chunk_into
        with ExpandedKemKey.from_keypair(recip) as exp:
            with StreamOpener.from_expanded(exp, pol, aad=aad) as opener:
                # Chunk 0: undersized buffer -> BufferTooSmallError with exact plaintext length, state preserved
                open_buf = bytearray(len(parts[0]) - 1)
                try:
                    opener.open_chunk_into(chunks[0], open_buf)
                    self.fail("Expected BufferTooSmallError")
                except BufferTooSmallError as exc:
                    self.assertEqual(exc.status_code, StatusCode.BUFFER_TOO_SMALL)
                    self.assertEqual(exc.required_len, len(parts[0]))
                    # Resize in-place right inside except block
                    open_buf.extend(bytes(exc.required_len - len(open_buf)))

                m0 = opener.open_chunk_into(chunks[0], open_buf)
                self.assertEqual(m0, len(parts[0]))
                self.assertEqual(bytes(open_buf[:m0]), parts[0])

                # Chunk 1: 0-byte plaintext opens cleanly into bytearray(0)
                m1 = opener.open_chunk_into(chunks[1], bytearray(0))
                self.assertEqual(m1, 0)

                # Tampered chunk raises AuthenticationFailedError
                tampered_c2 = bytearray(chunks[2])
                tampered_c2[-1] ^= 0x01
                with self.assertRaises(AuthenticationFailedError):
                    opener.open_chunk_into(tampered_c2, bytearray(len(parts[2])))

                # Chunk 2: open into sliced writable memoryview with sentinel guard bytes
                out_padded = bytearray(b"\x55" * 128)
                out_mv = memoryview(out_padded)[10:80]
                m2 = opener.open_chunk_into(chunks[2], out_mv)
                self.assertEqual(m2, len(parts[2]))
                self.assertEqual(bytes(out_mv[:m2]), parts[2])
                self.assertEqual(out_padded[:10], b"\x55" * 10)
                self.assertEqual(out_padded[10 + m2 : 20 + m2], b"\x55" * 10)
                out_mv.release()

                # Read-only / non-contiguous out_buf validation
                with self.assertRaises(TypeError):
                    opener.open_chunk_into(chunks[2], b"readonly")  # type: ignore[arg-type]
                with self.assertRaises(TypeError):
                    opener.open_chunk_into(chunks[2], memoryview(b"readonly"))
                with self.assertRaises(ValueError):
                    opener.open_chunk_into(chunks[2], memoryview(bytearray(32))[::2])

                opener.finish()

            # In-place aliasing (same bytearray for input & output) + non-'B' format memoryview
            shared_buf = bytearray(4096)
            shared_buf[:12] = b"in-place-msg"
            with StreamSealer(recip.ek, aad=aad, suite=suite, policy=pol) as sealer2:
                sealed_len = sealer2.seal_chunk_into(memoryview(shared_buf)[:12], shared_buf, is_final=True)
            u16_out = array.array("H", [0] * 64)
            u16_mv = memoryview(u16_out)
            with StreamOpener.from_expanded(exp, pol, aad=aad) as opener2:
                opened_len = opener2.open_chunk_into(memoryview(shared_buf)[:sealed_len], u16_mv)
                opener2.finish()
            self.assertEqual(opened_len, 12)
            self.assertEqual(u16_out.tobytes()[:opened_len], b"in-place-msg")
            u16_mv.release()

        # Closed opener rejects open_chunk_into
        with self.assertRaises(StreamStateViolationError):
            opener.open_chunk_into(chunks[0], bytearray(128))

    def test_stream_into_exclusive_scratch_no_provisional_leak_and_concurrent_mutation(self) -> None:
        suite = Suite.INTEROP_XWING
        pol = Policy.interop_xwing(min_key_epoch=1)
        recip = kem_keygen(suite=suite, key_epoch=1)
        aad = b"stream:exclusive-scratch-test"
        secret_pt = b"TOP-SECRET-STREAM-PLAINTEXT-MUST-NOT-LEAK-BEFORE-AUTH!" * 4

        with StreamSealer(recip.ek, aad=aad, suite=suite, policy=pol) as sealer:
            # 1. Multi-dimensional memoryview rejected cleanly
            mv_2d = memoryview(bytearray(4096)).cast("B", shape=(64, 64))
            try:
                with self.assertRaises(ValueError):
                    sealer.seal_chunk_into(secret_pt, mv_2d, is_final=False)
            finally:
                mv_2d.release()

            # 2. Verify seal_chunk_into passes a private scratch pointer disjoint from out_buf
            seal_out = bytearray(4096)
            caller_seal_view = (ctypes.c_uint8 * len(seal_out)).from_buffer(seal_out)
            caller_seal_addr = ctypes.addressof(caller_seal_view)
            del caller_seal_view

            lib = get_lib()
            real_seal_into = lib.ctai_stream_sealer_seal_chunk_into
            seen_seal_addrs: list[int] = []

            def spy_seal_into(
                handle: object,
                pt_ptr: object,
                pt_len: int,
                is_final: int,
                out_ptr: object,
                out_cap: int,
                out_len_ptr: object,
            ) -> int:
                if out_ptr:
                    seen_seal_addrs.append(ctypes.cast(out_ptr, ctypes.c_void_p).value or 0)
                return real_seal_into(handle, pt_ptr, pt_len, is_final, out_ptr, out_cap, out_len_ptr)

            with mock.patch.object(lib, "ctai_stream_sealer_seal_chunk_into", side_effect=spy_seal_into):
                c0_len = sealer.seal_chunk_into(secret_pt, seal_out, is_final=True)
            chunk0 = bytes(seal_out[:c0_len])
            self.assertEqual(len(seen_seal_addrs), 1)
            self.assertNotEqual(seen_seal_addrs[0], caller_seal_addr)

        # 3. Tampered ciphertext in open_chunk_into must NEVER write provisional plaintext or modify out_buf
        tampered = bytearray(chunk0)
        tampered[-1] ^= 0xFF
        sentinel = bytearray(b"\xCC" * (len(secret_pt) + 32))
        sentinel_copy = bytes(sentinel)

        with ExpandedKemKey.from_keypair(recip) as exp:
            with StreamOpener.from_expanded(exp, pol, aad=aad) as opener:
                mv_2d = memoryview(bytearray(4096)).cast("B", shape=(64, 64))
                try:
                    with self.assertRaises(ValueError):
                        opener.open_chunk_into(chunk0, mv_2d)
                finally:
                    mv_2d.release()

                caller_open_view = (ctypes.c_uint8 * len(sentinel)).from_buffer(sentinel)
                caller_open_addr = ctypes.addressof(caller_open_view)
                del caller_open_view

                real_open_into = lib.ctai_stream_opener_open_chunk_into
                seen_open_addrs: list[int] = []

                def spy_open_into(
                    handle: object,
                    chunk_ptr: object,
                    chunk_len: int,
                    out_ptr: object,
                    out_cap: int,
                    out_len_ptr: object,
                ) -> int:
                    if out_ptr:
                        seen_open_addrs.append(ctypes.cast(out_ptr, ctypes.c_void_p).value or 0)
                    return real_open_into(handle, chunk_ptr, chunk_len, out_ptr, out_cap, out_len_ptr)

                with mock.patch.object(lib, "ctai_stream_opener_open_chunk_into", side_effect=spy_open_into):
                    with self.assertRaises(AuthenticationFailedError):
                        opener.open_chunk_into(tampered, sentinel)
                self.assertEqual(len(seen_open_addrs), 1)
                self.assertNotEqual(seen_open_addrs[0], caller_open_addr)
                self.assertEqual(bytes(sentinel), sentinel_copy)
                self.assertNotIn(b"TOP-SECRET", bytes(sentinel))

                # Confirm out_buf has zero lingering buffer exports after authentication failure
                sentinel.extend(b"")

                # Valid chunk still opens cleanly afterward into the same buffer
                valid_len = opener.open_chunk_into(chunk0, sentinel)
                self.assertEqual(valid_len, len(secret_pt))
                self.assertEqual(bytes(sentinel[:valid_len]), secret_pt)
                opener.finish()

            # 4. Concurrent Python writer thread mutating shared bytearray during seal_chunk_into & open_chunk_into
            shared_out = bytearray(8192)
            stop_event = threading.Event()
            writer_errors: list[BaseException] = []
            leaked_secret = False

            def concurrent_mutator() -> None:
                nonlocal leaked_secret
                flip = 0
                try:
                    while not stop_event.is_set():
                        fill = 0xAA if (flip & 1) == 0 else 0x55
                        shared_out[0] = fill
                        shared_out[-1] = fill
                        if b"TAMPERED-SECRET-NEVER-VISIBLE" in shared_out:
                            leaked_secret = True
                        try:
                            shared_out.extend(b"\x00")
                            del shared_out[8192:]
                        except BufferError:
                            pass
                        flip += 1
                except BaseException as exc:  # pragma: no cover
                    writer_errors.append(exc)

            # Build chunks for concurrent open_chunk_into + tampered rejection
            tamp_secret = b"TAMPERED-SECRET-NEVER-VISIBLE-" * 16
            with StreamSealer(recip.ek, aad=aad, suite=suite, policy=pol) as s_gen:
                valid_chunks = [
                    s_gen.seal_chunk(f"conc-chunk-{i}".encode("utf-8"), is_final=(i == 19))
                    for i in range(20)
                ]
            with StreamSealer(recip.ek, aad=aad, suite=suite, policy=pol) as s_tamp:
                tamp_chunk = bytearray(s_tamp.seal_chunk(tamp_secret, is_final=True))
                tamp_chunk[-1] ^= 0x01

            mutator_thread = threading.Thread(target=concurrent_mutator)
            mutator_thread.start()
            try:
                # Concurrent seal_chunk_into with shared bytearray under mutation
                with StreamSealer(recip.ek, aad=aad, suite=suite, policy=pol) as conc_sealer:
                    for i in range(20):
                        if len(shared_out) < 4096:
                            shared_out[:] = bytearray(8192)
                        try:
                            written = conc_sealer.seal_chunk_into(
                                f"seal-conc-{i}".encode("utf-8"),
                                shared_out,
                                is_final=(i == 19),
                            )
                            self.assertGreater(written, 0)
                        except BufferTooSmallError:
                            pass

                # Concurrent open_chunk_into with tampered chunks (must never leak plaintext)
                with StreamOpener.from_expanded(exp, pol, aad=aad) as tamp_opener:
                    for _ in range(15):
                        if len(shared_out) < len(tamp_secret):
                            shared_out[:] = bytearray(8192)
                        try:
                            with self.assertRaises(AuthenticationFailedError):
                                tamp_opener.open_chunk_into(tamp_chunk, shared_out)
                        except BufferTooSmallError:
                            pass

                # Concurrent open_chunk_into with valid chunks (zero crash/UB)
                with StreamOpener.from_expanded(exp, pol, aad=aad) as conc_opener:
                    for c in valid_chunks:
                        if len(shared_out) < 64:
                            shared_out[:] = bytearray(8192)
                        try:
                            opened_n = conc_opener.open_chunk_into(c, shared_out)
                            self.assertGreater(opened_n, 0)
                        except BufferTooSmallError:
                            pass
            finally:
                stop_event.set()
                mutator_thread.join(timeout=10)
                self.assertFalse(mutator_thread.is_alive())

            self.assertEqual(writer_errors, [])
            self.assertFalse(leaked_secret)

        # 5. Verify ExclusiveOutBuffer unconditionally wipes scratch on normal & exception exit
        #    and leaves zero cyclic references or lingering buffer exports
        was_enabled = gc.isenabled()
        gc.collect()
        gc.disable()
        try:
            _pinned_type = ctypes.c_uint8 * 64
            gc.collect()
            target_ba = bytearray(b"\xEE" * 64)
            captured_scratch: list[_WipeableCBuffer] = []
            with ExclusiveOutBuffer(target_ba, name="target_ba") as out:
                assert out._scratch is not None
                captured_scratch.append(out._scratch)
                self.assertIsNone(out._scratch.buf._objects)
                self.assertIsNone(out.ptr._objects)
                buf_weakref = weakref.ref(out._scratch.buf)
                ctypes.memmove(out.ptr, b"S" * 32, 32)
                out.commit(32)
            self.assertEqual(bytes(target_ba[:32]), b"S" * 32)
            self.assertEqual(bytes(target_ba[32:]), b"\xEE" * 32)
            self.assertEqual(bytes(captured_scratch[0].buf), b"\x00" * 64)
            captured_scratch.clear()
            self.assertIsNone(buf_weakref())
            self.assertEqual(gc.collect(), 0)
            target_ba.extend(b"")

            target_err = bytearray(b"\xDD" * 64)
            captured_err: list[_WipeableCBuffer] = []
            err_weakref: weakref.ReferenceType[object] | None = None
            with self.assertRaises(RuntimeError):
                with ExclusiveOutBuffer(target_err, name="target_err") as out_err:
                    assert out_err._scratch is not None
                    captured_err.append(out_err._scratch)
                    err_weakref = weakref.ref(out_err._scratch.buf)
                    ctypes.memmove(out_err.ptr, b"SECRET" * 8, 48)
                    raise RuntimeError("simulated auth failure")
            self.assertEqual(bytes(target_err), b"\xDD" * 64)
            self.assertEqual(bytes(captured_err[0].buf), b"\x00" * 64)
            captured_err.clear()
            assert err_weakref is not None
            self.assertIsNone(err_weakref())
            target_err.extend(b"")

            del _pinned_type
        finally:
            if was_enabled:
                gc.enable()


class TestBatchOperations(unittest.TestCase):
    def test_open_batch_expanded_mixed_results_and_memory_free_hygiene(self) -> None:
        suite = Suite.INTEROP_XWING
        pol_sig = Policy.interop_xwing(min_key_epoch=2, require_sender_signature=True)
        pol_nosig = Policy.interop_xwing(min_key_epoch=2, require_sender_signature=False)

        bob = kem_keygen(suite=suite, key_epoch=2)
        alice = sig_keygen(suite=suite, key_epoch=2)
        eve = sig_keygen(suite=suite, key_epoch=2)

        # Build a mixed batch:
        # 0: valid signed payload with custom AAD
        # 1: valid empty plaintext b"" with empty AAD
        # 2: tampered ciphertext
        # 3: valid envelope opened with wrong AAD
        # 4: signed by wrong sender (eve)
        # 5: malformed header bytes
        # 6: unsigned envelope under require_sender_signature=True policy
        with ctai.PreparedSigKey.from_keypair(alice) as alice_prep, \
             ctai.PreparedSigKey.from_keypair(eve) as eve_prep, \
             ctai.ExpandedKemKey.from_keypair(bob) as bob_exp:
            env0 = ctai.seal_prepared(alice_prep, bob.ek, b"batch-msg-0", aad=b"aad-0", policy=pol_sig)
            env1 = ctai.seal_prepared(alice_prep, bob.ek, b"", aad=b"", policy=pol_sig)
            env2 = bytearray(ctai.seal_prepared(alice_prep, bob.ek, b"tamper-me", aad=b"aad-2", policy=pol_sig))
            env2[-1] ^= 0xFF
            env3 = ctai.seal_prepared(alice_prep, bob.ek, b"wrong-aad-msg", aad=b"real-aad", policy=pol_sig)
            env4 = ctai.seal_prepared(eve_prep, bob.ek, b"wrong-sender", aad=b"aad-4", policy=pol_sig)
            env5 = b"\xDE\xAD\xBE\xEF"
            env6 = seal(bob.ek, b"unsigned-msg", aad=b"aad-6", suite=suite, policy=pol_nosig)

            envelopes = [env0, env1, bytes(env2), env3, env4, env5, env6]
            aads = [b"aad-0", None, b"aad-2", b"wrong-aad", b"aad-4", b"", b"aad-6"]

            results = ctai.open_batch_expanded(
                bob_exp,
                envelopes,
                aads=aads,
                policy=pol_sig,
                expected_sender_vk=alice.vk,
            )
            self.assertEqual(len(results), 7)
            self.assertEqual(results[0], (StatusCode.OK, b"batch-msg-0"))
            self.assertEqual(results[1], (StatusCode.OK, b""))
            self.assertEqual(results[2], (StatusCode.AUTHENTICATION_FAILED, None))
            self.assertEqual(results[3], (StatusCode.AUTHENTICATION_FAILED, None))
            self.assertEqual(results[4], (StatusCode.AUTHENTICATION_FAILED, None))
            self.assertEqual(results[5], (StatusCode.MALFORMED_HEADER, None))
            self.assertEqual(results[6], (StatusCode.POLICY_VIOLATION, None))

            # aads=None defaults every item's AAD to empty bytes
            no_aad_envs = [
                seal(bob.ek, f"no-aad-{i}".encode("utf-8"), aad=b"", suite=suite, policy=pol_nosig)
                for i in range(4)
            ]
            no_aad_res = ctai.open_batch_expanded(bob_exp, no_aad_envs, aads=None, policy=pol_nosig)
            self.assertEqual(
                no_aad_res,
                [(StatusCode.OK, f"no-aad-{i}".encode("utf-8")) for i in range(4)],
            )

            # Empty batch returns []
            self.assertEqual(ctai.open_batch_expanded(bob_exp, [], policy=pol_nosig), [])

            # Mismatched aads length, oversized batch > 65536, & wrong container type rejected
            with self.assertRaises(InvalidArgumentError):
                open_batch_expanded(bob_exp, [env0, env1], aads=[b"only-one"], policy=pol_sig)
            with self.assertRaises(InvalidArgumentError):
                open_batch_expanded(bob_exp, (b"" for _ in range(65_537)), policy=pol_nosig)
            with self.assertRaises(TypeError):
                open_batch_expanded(bob_exp, env0, policy=pol_sig)  # type: ignore[arg-type]

            # Memory-free hygiene: verify ctai_buffer_free is invoked for EVERY slot even if copy fails
            lib = get_lib()
            real_free = lib.ctai_buffer_free
            free_calls = 0

            def counting_free(buf_ptr: object) -> None:
                nonlocal free_calls
                free_calls += 1
                real_free(buf_ptr)

            with mock.patch.object(lib, "ctai_buffer_free", side_effect=counting_free):
                res_hygiene = open_batch_expanded(
                    bob_exp,
                    no_aad_envs,
                    policy=pol_nosig,
                )
                self.assertEqual(len(res_hygiene), 4)
            self.assertEqual(free_calls, 4)

            free_calls = 0
            with mock.patch.object(lib, "ctai_buffer_free", side_effect=counting_free), \
                 mock.patch.object(ctai, "buffer_to_bytes", side_effect=MemoryError("simulated")):
                with self.assertRaises(MemoryError):
                    open_batch_expanded(bob_exp, no_aad_envs, policy=pol_nosig)
            self.assertEqual(free_calls, 4)

        # Sovereign default 0x0102 FrodoKEM with cached Matrix A batch open
        frodo_pol = Policy.sovereign_max(min_key_epoch=1)
        frodo_bob = kem_keygen(suite=Suite.SOVEREIGN_MAX_FRODO, key_epoch=1)
        frodo_envs = [
            seal(frodo_bob.ek, f"frodo-{i}".encode("utf-8"), suite=Suite.SOVEREIGN_MAX_FRODO, policy=frodo_pol)
            for i in range(3)
        ]
        with ExpandedKemKey.from_keypair(frodo_bob, cache_matrix_a=True) as frodo_exp:
            frodo_res = open_batch_expanded(frodo_exp, frodo_envs, policy=frodo_pol)
            self.assertEqual(
                frodo_res,
                [(StatusCode.OK, f"frodo-{i}".encode("utf-8")) for i in range(3)],
            )

    def test_verify_batch_attached_detached_mixed_and_validation(self) -> None:
        suite = Suite.INTEROP_XWING
        pol = Policy.interop_xwing(min_key_epoch=1)
        alice = sig_keygen(suite=suite, key_epoch=1)
        eve = sig_keygen(suite=suite, key_epoch=1)

        with ctai.PreparedSigKey.from_keypair(alice) as alice_prep, \
             ctai.PreparedSigKey.from_keypair(eve) as eve_prep:
            # 1. Attached batch with valid, tampered, wrong AAD, wrong signer, malformed
            att_ok = ctai.sign_prepared(alice_prep, b"msg-0", aad=b"a0", detached=False, policy=pol)
            att_tampered = bytearray(ctai.sign_prepared(alice_prep, b"msg-1", aad=b"a1", detached=False, policy=pol))
            att_tampered[-1] ^= 0x01
            att_wrong_aad = ctai.sign_prepared(alice_prep, b"msg-2", aad=b"real-a2", detached=False, policy=pol)
            att_wrong_signer = ctai.sign_prepared(eve_prep, b"msg-3", aad=b"a3", detached=False, policy=pol)
            att_malformed = b"\x00\x01\x02"

            statuses = ctai.verify_batch(
                alice.vk,
                [att_ok, bytes(att_tampered), att_wrong_aad, att_wrong_signer, att_malformed],
                aads=[b"a0", b"a1", b"wrong-a2", b"a3", b""],
                suite=suite,
                policy=pol,
            )
            self.assertEqual(
                statuses,
                [
                    StatusCode.OK,
                    StatusCode.AUTHENTICATION_FAILED,
                    StatusCode.AUTHENTICATION_FAILED,
                    StatusCode.AUTHENTICATION_FAILED,
                    StatusCode.MALFORMED_HEADER,
                ],
            )
            self.assertTrue(all(isinstance(s, int) for s in statuses))

            # 2. Mixed attached (None) + detached (bytes) + empty detached (b"") + tampered detached
            det_ok = ctai.sign_prepared(alice_prep, b"det-payload", aad=b"d0", detached=True, policy=pol)
            det_empty = ctai.sign_prepared(alice_prep, b"", aad=b"d1", detached=True, policy=pol)
            det_bad = ctai.sign_prepared(alice_prep, b"original", aad=b"d2", detached=True, policy=pol)
            att_in_mix = ctai.sign_prepared(alice_prep, b"attached-in-mix", aad=b"d3", detached=False, policy=pol)

            det_statuses = ctai.verify_batch(
                alice.vk,
                [det_ok, det_empty, det_bad, att_in_mix],
                detached_msgs=[b"det-payload", b"", b"tampered", None],
                aads=[b"d0", b"d1", b"d2", b"d3"],
                suite=suite,
                policy=pol,
            )
            self.assertEqual(
                det_statuses,
                [
                    StatusCode.OK,
                    StatusCode.OK,
                    StatusCode.AUTHENTICATION_FAILED,
                    StatusCode.OK,
                ],
            )

            # 3. Default aads=None and empty batch
            att_no_aad = ctai.sign_prepared(alice_prep, b"plain", aad=b"", detached=False, policy=pol)
            self.assertEqual(
                ctai.verify_batch(alice.vk, [att_no_aad], suite=suite, policy=pol),
                [StatusCode.OK],
            )
            self.assertEqual(ctai.verify_batch(alice.vk, [], suite=suite, policy=pol), [])

            # 4. Validation errors
            with self.assertRaises(InvalidArgumentError):
                verify_batch(alice.vk, [att_ok], aads=[b"a", b"b"], suite=suite, policy=pol)
            with self.assertRaises(InvalidArgumentError):
                verify_batch(alice.vk, [att_ok], detached_msgs=[], suite=suite, policy=pol)
            with self.assertRaises(InvalidArgumentError):
                verify_batch(alice.vk, (b"" for _ in range(65_537)), suite=suite, policy=pol)
            with self.assertRaises(MalformedHeaderError):
                verify_batch(b"", [att_ok], suite=suite, policy=pol)
            with self.assertRaises(TypeError):
                verify_batch(alice.vk, att_ok, suite=suite, policy=pol)  # type: ignore[arg-type]


class TestTurboAndStreamAegisSuites(unittest.TestCase):
    def test_turbo_mrae_suites_roundtrip_policy_and_cached_matrix_a(self) -> None:
        turbo_cases = [
            (Suite.SOVEREIGN_TURBO_MRAE, "0x0112"),
            (Suite.SOVEREIGN_TURBO_SW_MRAE, "0x0113"),
        ]
        for suite, label in turbo_cases:
            with self.subTest(suite=label):
                pol_sig = Policy.sovereign_max(min_key_epoch=2, require_sender_signature=True)
                pol_stream = Policy.sovereign_max(min_key_epoch=2)

                with kem_keygen(suite=suite, key_epoch=2) as bob, \
                     kem_keygen(suite=suite, key_epoch=2) as charlie, \
                     sig_keygen(suite=suite, key_epoch=2) as alice:
                    pt = f"turbo-mrae-{label}-payload".encode("utf-8")
                    aad = f"aad-{label}".encode("utf-8")

                    # 0x01 SingleRecip with StE + open_envelope and open_expanded(cache_matrix_a=True)
                    env = seal(
                        bob.ek,
                        pt,
                        aad=aad,
                        suite=suite,
                        policy=pol_sig,
                        sender_sk_seed=alice.sk_seed,
                        sender_epoch=2,
                    )
                    hdr = inspect_header(env)
                    self.assertEqual(hdr.suite_id, suite)
                    self.assertEqual(hdr.envelope_type, EnvelopeType.SINGLE_RECIP)
                    self.assertEqual(hdr.flags, FLAG_ATTACHED_SIG)
                    self.assertEqual(hdr.key_epoch, 2)

                    self.assertEqual(
                        open_envelope(
                            bob.sk_seed,
                            env,
                            aad=aad,
                            recipient_epoch=2,
                            suite=suite,
                            policy=pol_sig,
                            expected_sender_vk=alice.vk,
                        ),
                        pt,
                    )

                    with ExpandedKemKey.from_keypair(bob, cache_matrix_a=True) as bob_exp, \
                         PreparedSigKey.from_keypair(alice) as alice_prep:
                        self.assertTrue(bob_exp.cache_matrix_a)
                        self.assertEqual(
                            open_expanded(
                                bob_exp,
                                env,
                                aad=aad,
                                policy=pol_sig,
                                expected_sender_vk=alice.vk,
                            ),
                            pt,
                        )

                        # 0x02 MultiRecip via prepared signing key + expanded KEM key
                        menv = multi_seal_prepared(
                            alice_prep,
                            [bob.ek, charlie.ek],
                            pt,
                            aad=aad,
                            recipient_mode=RecipientMode.ANONYMOUS,
                            policy=pol_sig,
                        )
                        self.assertEqual(
                            multi_open_expanded(
                                bob_exp,
                                menv,
                                aad=aad,
                                policy=pol_sig,
                                expected_sender_vk=alice.vk,
                            ),
                            pt,
                        )

                        # 0x03 Signed via prepared signing key
                        sig_env = sign_prepared(alice_prep, pt, aad=aad, policy=pol_stream)
                        self.assertEqual(
                            verify(alice.vk, sig_env, aad=aad, suite=suite, policy=pol_stream),
                            pt,
                        )

                        # 0x04 StreamChunk via StreamOpener.from_expanded with cache_matrix_a=True
                        with StreamSealer(bob.ek, aad=aad, suite=suite, policy=pol_stream) as sealer:
                            c0 = sealer.seal_chunk(b"turbo-part-0|", is_final=False)
                            c1 = sealer.seal_chunk(b"turbo-part-1", is_final=True)
                        with StreamOpener.from_expanded(bob_exp, pol_stream, aad=aad) as opener:
                            out = opener.open_chunk(c0) + opener.open_chunk(c1)
                            opener.finish()
                        self.assertEqual(out, b"turbo-part-0|turbo-part-1")

    def test_sovereign_stream_aegis_policy_gating_and_expanded_cached_matrix_a(self) -> None:
        suite = Suite.SOVEREIGN_STREAM_AEGIS
        strict_pol = Policy.sovereign_max(min_key_epoch=1)
        hft_pol = Policy.sovereign_stream_hft(min_key_epoch=1)
        hft_sig_pol = Policy.sovereign_stream_hft(min_key_epoch=1, require_sender_signature=True)

        with kem_keygen(suite=suite, key_epoch=1) as bob, \
             sig_keygen(suite=suite, key_epoch=1) as alice:
            aad = b"hft:aegis-stream"
            pt = b"ultra-low-latency-aegis-payload"

            # 0x0114 MUST be rejected by Policy.sovereign_max (non-MRAE) across seal & streaming
            with self.assertRaises(PolicyViolationError):
                seal(bob.ek, pt, aad=aad, suite=suite, policy=strict_pol)
            with self.assertRaises(PolicyViolationError):
                StreamSealer(bob.ek, aad=aad, suite=suite, policy=strict_pol)
            with self.assertRaises(PolicyViolationError):
                StreamOpener(bob.sk_seed, aad=aad, recipient_epoch=1, suite=suite, policy=strict_pol)

            # Accepted by Policy.sovereign_stream_hft for single-recipient StE and streaming
            env = seal(
                bob.ek,
                pt,
                aad=aad,
                suite=suite,
                policy=hft_sig_pol,
                sender_sk_seed=alice.sk_seed,
                sender_epoch=1,
            )
            hdr = inspect_header(env)
            self.assertEqual(hdr.suite_id, suite)
            self.assertEqual(hdr.envelope_type, EnvelopeType.SINGLE_RECIP)
            self.assertEqual(hdr.flags, FLAG_ATTACHED_SIG)

            # Opening under Policy.sovereign_max must still be rejected
            with self.assertRaises(PolicyViolationError):
                open_envelope(
                    bob.sk_seed,
                    env,
                    aad=aad,
                    recipient_epoch=1,
                    suite=suite,
                    policy=Policy.sovereign_max(min_key_epoch=1, require_sender_signature=True),
                    expected_sender_vk=alice.vk,
                )

            with ExpandedKemKey.from_keypair(bob, cache_matrix_a=True) as bob_exp:
                self.assertTrue(bob_exp.cache_matrix_a)
                self.assertEqual(
                    open_expanded(
                        bob_exp,
                        env,
                        aad=aad,
                        policy=hft_sig_pol,
                        expected_sender_vk=alice.vk,
                    ),
                    pt,
                )

                # StreamOpener.from_expanded rejects Policy.sovereign_max and accepts Policy.sovereign_stream_hft
                with self.assertRaises(PolicyViolationError):
                    StreamOpener.from_expanded(bob_exp, strict_pol, aad=aad)

                with StreamSealer(bob.ek, aad=aad, suite=suite, policy=hft_pol) as sealer:
                    c0 = sealer.seal_chunk(b"aegis-frame-0|", is_final=False)
                    c1 = sealer.seal_chunk(b"aegis-frame-1", is_final=True)
                with StreamOpener.from_expanded(bob_exp, hft_pol, aad=aad) as opener:
                    out = opener.open_chunk(c0) + opener.open_chunk(c1)
                    opener.finish()
                self.assertEqual(out, b"aegis-frame-0|aegis-frame-1")


class TestSessionChannel(unittest.TestCase):
    def test_session_and_merkle_ffi_signatures_and_constants(self) -> None:
        self.assertEqual(CTAI_SESSION_KEY_PHASE_MIN, 64)
        self.assertEqual(CTAI_SESSION_KEY_PHASE_MAX, 1_048_576)
        self.assertEqual(CTAI_MAX_MERKLE_BATCH_LEAVES, 65_536)
        self.assertEqual(CTAI_MAX_MERKLE_AGGREGATE_BYTES, 256 * 1024 * 1024)
        self.assertEqual(SESSION_KEY_PHASE_MIN, 64)
        self.assertEqual(SESSION_KEY_PHASE_MAX, 1_048_576)
        self.assertEqual(MAX_MERKLE_BATCH_LEAVES, 65_536)
        self.assertEqual(MAX_MERKLE_AGGREGATE_BYTES, 256 * 1024 * 1024)

        for handle_cls in (
            CtaiSessionPendingHandle,
            CtaiSessionChannelHandle,
            CtaiSessionPendingRekeyHandle,
            CtaiMerkleBatchHandle,
            CtaiMerkleVerifiedRootHandle,
        ):
            self.assertTrue(issubclass(handle_cls, ctypes.Structure))

        lib = get_lib()
        expected_symbols = [
            "ctai_session_initiate",
            "ctai_session_accept_expanded",
            "ctai_session_finish_initiator",
            "ctai_session_set_key_phase_limit",
            "ctai_session_frame_wire_len",
            "ctai_session_seal_frame_into",
            "ctai_session_open_frame_into",
            "ctai_session_initiate_pq_rekey",
            "ctai_session_apply_pq_rekey_expanded",
            "ctai_session_activate_pq_rekey",
            "ctai_session_cancel_pending_pq_rekey",
            "ctai_session_info",
            "ctai_session_pending_free",
            "ctai_session_channel_free",
            "ctai_session_pending_rekey_free",
            "ctai_merkle_sign_batch_prepared",
            "ctai_merkle_batch_header",
            "ctai_merkle_batch_leaf_count",
            "ctai_merkle_batch_extract_proof",
            "ctai_merkle_verify_header",
            "ctai_merkle_verify_item_proof",
            "ctai_merkle_batch_free",
            "ctai_merkle_verified_root_free",
        ]
        for sym in expected_symbols:
            fn = getattr(lib, sym)
            self.assertIsNotNone(fn.argtypes, f"{sym}.argtypes was not configured")

    def test_session_suites_roundtrip_cached_matrix_a_and_policy_gating(self) -> None:
        suite_cases = [
            (Suite.SOVEREIGN_MAX_FRODO, Policy.sovereign_max, "0x0102"),
            (Suite.SOVEREIGN_TURBO_MRAE, Policy.sovereign_max, "0x0112"),
            (Suite.SOVEREIGN_TURBO_SW_MRAE, Policy.sovereign_max, "0x0113"),
            (Suite.SOVEREIGN_STREAM_AEGIS, Policy.sovereign_stream_hft, "0x0114"),
            (Suite.INTEROP_XWING, Policy.interop_xwing, "0x0201"),
        ]
        for suite, pol_factory, label in suite_cases:
            with self.subTest(suite=label):
                pol = pol_factory(min_key_epoch=2)
                aad = f"session-aad-{label}".encode("utf-8")

                with kem_keygen(suite=suite, key_epoch=2) as responder_kp, \
                     ExpandedKemKey.from_keypair(responder_kp, cache_matrix_a=True) as responder_dk:
                    # 0x0114 must be blocked under default Policy.sovereign_max
                    if suite == Suite.SOVEREIGN_STREAM_AEGIS:
                        with self.assertRaises(PolicyViolationError):
                            SessionChannel.initiate(
                                responder_kp.ek,
                                suite_id=suite,
                                policy=Policy.sovereign_max(min_key_epoch=2),
                                aad=aad,
                            )

                    # SessionChannel rejects require_sender_signature=True
                    sig_pol = pol_factory(min_key_epoch=2, require_sender_signature=True)
                    with self.assertRaises(PolicyViolationError):
                        SessionChannel.initiate(
                            responder_kp.ek,
                            suite_id=suite,
                            policy=sig_pol,
                            aad=aad,
                        )

                    # Mismatched AAD binds into Flight 2 confirmation and fails finish()
                    p_wrong_aad, ch_wrong_aad = session_initiate(
                        responder_kp.ek,
                        suite_id=suite,
                        policy=pol,
                        aad=aad,
                    )
                    with p_wrong_aad:
                        bad_resp_ch, bad_sh = session_accept_expanded(
                            responder_dk,
                            ch_wrong_aad,
                            policy=pol,
                            aad=b"wrong-aad",
                        )
                        bad_resp_ch.close()
                        with self.assertRaises(AuthenticationFailedError):
                            p_wrong_aad.finish(bad_sh)

                    # Flight 1 -> Flight 2 -> Finish
                    pending, client_hello = session_initiate(
                        responder_kp.ek,
                        suite_id=suite,
                        policy=pol,
                        aad=aad,
                    )
                    with pending:
                        # accept_expanded rejects require_sender_signature=True
                        with self.assertRaises(PolicyViolationError):
                            session_accept_expanded(
                                responder_dk,
                                client_hello,
                                policy=sig_pol,
                                aad=aad,
                            )

                        # Suite mismatch on accept fails with InvalidArgumentError
                        other_suite = (
                            Suite.INTEROP_XWING
                            if suite != Suite.INTEROP_XWING
                            else Suite.SOVEREIGN_MAX_FRODO
                        )
                        with self.assertRaises(InvalidArgumentError):
                            SessionChannel.accept_expanded(
                                responder_dk,
                                client_hello,
                                suite_id=other_suite,
                                policy=Policy.interop_xwing(min_key_epoch=2),
                                aad=aad,
                            )

                        responder_ch, server_hello = session_accept_expanded(
                            responder_dk,
                            client_hello,
                            policy=pol,
                            aad=aad,
                        )
                        initiator_ch = pending.finish(server_hello)
                        self.assertTrue(pending.closed)

                    with initiator_ch, responder_ch:
                        info_i = initiator_ch.info()
                        info_r = responder_ch.info()
                        self.assertIsInstance(info_i, SessionInfo)
                        self.assertEqual(info_i, info_r)
                        self.assertEqual(info_i.suite_id, suite)
                        self.assertEqual(info_i.pq_rekey_epoch, 0)
                        self.assertEqual(info_i.tx_phase_generation, 0)
                        self.assertEqual(info_i.rx_phase_generation, 0)
                        self.assertEqual(initiator_ch.suite_id, suite)
                        self.assertEqual(initiator_ch.pq_rekey_epoch, 0)
                        self.assertEqual(initiator_ch.tx_phase_generation, 0)
                        self.assertEqual(initiator_ch.rx_phase_generation, 0)

                        # Bidirectional frames including empty 0-byte plaintext
                        for payload in (b"", f"i-to-r-{label}".encode("utf-8")):
                            frame = initiator_ch.seal_frame(payload)
                            self.assertEqual(len(frame), initiator_ch.frame_wire_len(len(payload)))
                            hdr = inspect_header(frame)
                            self.assertEqual(hdr.suite_id, suite)
                            self.assertEqual(hdr.envelope_type, EnvelopeType.SESSION_CHANNEL)
                            self.assertEqual(responder_ch.open_frame(frame), payload)
                            # Replay rejected
                            with self.assertRaises(StreamStateViolationError):
                                responder_ch.open_frame(frame)

                        for payload in (b"", f"r-to-i-{label}".encode("utf-8")):
                            frame = responder_ch.seal_frame(bytearray(payload))
                            self.assertEqual(initiator_ch.open_frame(memoryview(frame)), payload)

    def test_session_frame_into_exclusive_buffer_no_provisional_leak_and_buffer_too_small(self) -> None:
        suite = Suite.INTEROP_XWING
        pol = Policy.interop_xwing(min_key_epoch=1)
        aad = b"session:exclusive-into"
        secret_pt = b"TOP-SECRET-SESSION-FRAME-PLAINTEXT-NO-LEAK!" * 4

        with kem_keygen(suite=suite, key_epoch=1) as bob, \
             ExpandedKemKey.from_keypair(bob) as bob_dk:
            pending, ch = SessionChannel.initiate(bob.ek, suite_id=suite, policy=pol, aad=aad)
            with pending:
                responder, sh = SessionChannel.accept_expanded(bob_dk, ch, policy=pol, aad=aad)
                initiator = pending.finish(sh)

            with initiator, responder:
                expected_wire_len = initiator.frame_wire_len(len(secret_pt))
                self.assertGreater(expected_wire_len, len(secret_pt))

                # 1. Probe with bytearray(0) and undersized buffer -> BufferTooSmallError with required_length
                seal_buf = bytearray(0)
                with self.assertRaises(BufferTooSmallError) as err0:
                    initiator.seal_frame_into(secret_pt, seal_buf)
                self.assertEqual(err0.exception.status_code, StatusCode.BUFFER_TOO_SMALL)
                self.assertEqual(err0.exception.required_len, expected_wire_len)
                self.assertEqual(err0.exception.required_length, expected_wire_len)

                small_buf = bytearray(expected_wire_len - 1)
                with self.assertRaises(BufferTooSmallError) as err1:
                    initiator.seal_frame_into(secret_pt, small_buf)
                self.assertEqual(err1.exception.required_length, expected_wire_len)

                # Resize in-place inside except confirms zero lingering exports
                try:
                    initiator.seal_frame_into(secret_pt, seal_buf)
                    self.fail("Expected BufferTooSmallError")
                except BufferTooSmallError as exc:
                    assert exc.required_length is not None
                    seal_buf.extend(bytes(exc.required_length - len(seal_buf)))

                # Spy verifies ExclusiveOutBuffer passes private scratch disjoint from caller buffer
                lib = get_lib()
                caller_seal_view = (ctypes.c_uint8 * len(seal_buf)).from_buffer(seal_buf)
                caller_seal_addr = ctypes.addressof(caller_seal_view)
                del caller_seal_view
                real_seal_into = lib.ctai_session_seal_frame_into
                seen_seal_addrs: list[int] = []

                def spy_seal(
                    handle: object,
                    pt_ptr: object,
                    pt_len: int,
                    out_ptr: object,
                    out_cap: int,
                    out_w_ptr: object,
                ) -> int:
                    if out_ptr:
                        seen_seal_addrs.append(ctypes.cast(out_ptr, ctypes.c_void_p).value or 0)
                    return real_seal_into(handle, pt_ptr, pt_len, out_ptr, out_cap, out_w_ptr)

                with mock.patch.object(lib, "ctai_session_seal_frame_into", side_effect=spy_seal):
                    written = initiator.seal_frame_into(secret_pt, seal_buf)
                self.assertEqual(written, expected_wire_len)
                self.assertEqual(len(seen_seal_addrs), 1)
                self.assertNotEqual(seen_seal_addrs[0], caller_seal_addr)
                valid_frame = bytes(seal_buf[:written])

                # 2. open_frame_into with undersized buffer -> BufferTooSmallError, replay window untouched
                open_buf = bytearray(len(secret_pt) - 1)
                try:
                    responder.open_frame_into(valid_frame, open_buf)
                    self.fail("Expected BufferTooSmallError")
                except BufferTooSmallError as exc:
                    self.assertEqual(exc.status_code, StatusCode.BUFFER_TOO_SMALL)
                    self.assertEqual(exc.required_len, len(secret_pt))
                    self.assertEqual(exc.required_length, len(secret_pt))
                    open_buf.extend(bytes(exc.required_length - len(open_buf)))

                # 3. Tampered frame MUST NOT touch caller out_buf (zero provisional plaintext leakage)
                tampered = bytearray(valid_frame)
                tampered[-1] ^= 0xFF
                sentinel = bytearray(b"\xCC" * (len(secret_pt) + 32))
                sentinel_orig = bytes(sentinel)

                caller_open_view = (ctypes.c_uint8 * len(sentinel)).from_buffer(sentinel)
                caller_open_addr = ctypes.addressof(caller_open_view)
                del caller_open_view
                real_open_into = lib.ctai_session_open_frame_into
                seen_open_addrs: list[int] = []

                def spy_open(
                    handle: object,
                    fr_ptr: object,
                    fr_len: int,
                    out_ptr: object,
                    out_cap: int,
                    out_w_ptr: object,
                ) -> int:
                    if out_ptr:
                        seen_open_addrs.append(ctypes.cast(out_ptr, ctypes.c_void_p).value or 0)
                    return real_open_into(handle, fr_ptr, fr_len, out_ptr, out_cap, out_w_ptr)

                with mock.patch.object(lib, "ctai_session_open_frame_into", side_effect=spy_open):
                    with self.assertRaises(AuthenticationFailedError):
                        responder.open_frame_into(tampered, sentinel)
                self.assertEqual(len(seen_open_addrs), 1)
                self.assertNotEqual(seen_open_addrs[0], caller_open_addr)
                self.assertEqual(bytes(sentinel), sentinel_orig)
                self.assertNotIn(b"TOP-SECRET", bytes(sentinel))
                sentinel.extend(b"")  # Zero lingering buffer exports

                # 4. Valid frame still opens cleanly into resized open_buf
                opened_n = responder.open_frame_into(valid_frame, open_buf)
                self.assertEqual(opened_n, len(secret_pt))
                self.assertEqual(bytes(open_buf[:opened_n]), secret_pt)

                # 5. Empty 0-byte frame opens cleanly into bytearray(0)
                empty_frame = initiator.seal_frame(b"")
                self.assertEqual(responder.open_frame_into(empty_frame, bytearray(0)), 0)

                # 6. In-place aliasing (shared bytearray) & invalid out_buf types
                shared = bytearray(256)
                shared[:11] = b"alias-frame"
                n_alias = initiator.seal_frame_into(memoryview(shared)[:11], shared)
                n_open = responder.open_frame_into(memoryview(shared)[:n_alias], shared)
                self.assertEqual(n_open, 11)
                self.assertEqual(bytes(shared[:n_open]), b"alias-frame")

                with self.assertRaises(TypeError):
                    initiator.seal_frame_into(b"x", b"readonly")  # type: ignore[arg-type]
                with self.assertRaises(TypeError):
                    responder.open_frame_into(valid_frame, memoryview(b"readonly"))
                with self.assertRaises(ValueError):
                    initiator.seal_frame_into(b"x", memoryview(bytearray(128))[::2])

    def test_session_key_phase_rotation_and_limit_validation(self) -> None:
        suite = Suite.INTEROP_XWING
        pol = Policy.interop_xwing(min_key_epoch=1)

        with kem_keygen(suite=suite, key_epoch=1) as bob, \
             ExpandedKemKey.from_keypair(bob) as bob_dk:
            pending, ch = SessionChannel.initiate(bob.ek, suite_id=suite, policy=pol)
            with pending:
                responder, sh = SessionChannel.accept_expanded(bob_dk, ch, policy=pol)
                initiator = pending.finish(sh)

            with initiator, responder:
                # Out-of-range limits rejected cleanly
                with self.assertRaises(InvalidArgumentError):
                    initiator.set_key_phase_limit(SESSION_KEY_PHASE_MIN - 1)
                with self.assertRaises(InvalidArgumentError):
                    initiator.set_key_phase_limit(SESSION_KEY_PHASE_MAX + 1)
                with self.assertRaises(InvalidArgumentError):
                    initiator.set_key_phase_limit(-1)
                with self.assertRaises(TypeError):
                    initiator.set_key_phase_limit(True)  # type: ignore[arg-type]

                initiator.set_key_phase_limit(SESSION_KEY_PHASE_MIN)
                responder.set_key_phase_limit(SESSION_KEY_PHASE_MIN)

                self.assertEqual(initiator.tx_phase_generation, 0)
                self.assertEqual(responder.rx_phase_generation, 0)

                for i in range(SESSION_KEY_PHASE_MIN + 1):
                    msg = f"phase-msg-{i}".encode("utf-8")
                    frame = initiator.seal_frame(msg)
                    self.assertEqual(responder.open_frame(frame), msg)

                self.assertGreaterEqual(initiator.tx_phase_generation, 1)
                self.assertEqual(responder.rx_phase_generation, initiator.tx_phase_generation)

                # Reverse direction also rotates cleanly
                for i in range(SESSION_KEY_PHASE_MIN + 1):
                    msg = f"rev-phase-{i}".encode("utf-8")
                    frame = responder.seal_frame(msg)
                    self.assertEqual(initiator.open_frame(frame), msg)

                self.assertGreaterEqual(responder.tx_phase_generation, 1)
                self.assertEqual(initiator.rx_phase_generation, responder.tx_phase_generation)

    def test_session_pq_rekey_cancel_activation_and_responder_rejection(self) -> None:
        suite = Suite.SOVEREIGN_MAX_FRODO
        pol = Policy.sovereign_max(min_key_epoch=1)

        with kem_keygen(suite=suite, key_epoch=1) as bob, \
             ExpandedKemKey.from_keypair(bob, cache_matrix_a=True) as bob_dk, \
             kem_keygen(suite=Suite.INTEROP_XWING, key_epoch=1) as other_bob, \
             ExpandedKemKey.from_keypair(other_bob) as other_dk:
            pending, ch = SessionChannel.initiate(bob.ek, suite_id=suite, policy=pol, aad=b"pcs")
            with pending:
                responder, sh = SessionChannel.accept_expanded(bob_dk, ch, policy=pol, aad=b"pcs")
                initiator = pending.finish(sh)

            with initiator, responder:
                # 1. Responder cannot initiate PQ PCS rekey (initiator-owned)
                with self.assertRaises(StreamStateViolationError):
                    responder.initiate_pq_rekey(bob.ek, policy=pol)

                # 2. Initiator initiates single-flight rekey; second concurrent rekey rejected
                pending_rk1, _wire1 = initiator.initiate_pq_rekey(bob.ek, policy=pol)
                self.assertIsInstance(pending_rk1, SessionPendingRekey)
                with pending_rk1:
                    with self.assertRaises(StreamStateViolationError):
                        initiator.initiate_pq_rekey(bob.ek, policy=pol)

                    # 3. Cancel pending rekey on initiator -> stale handle rejected on activate
                    initiator.cancel_pending_pq_rekey()
                    with self.assertRaises(StreamStateViolationError):
                        initiator.activate_pq_rekey(pending_rk1)
                    self.assertTrue(pending_rk1.closed)

                # 4. Fresh rekey after cancel succeeds end-to-end
                pending_rk2, wire2 = initiator.initiate_pq_rekey(bob.ek, policy=pol)
                with pending_rk2:
                    # Suite mismatch on responder apply -> InvalidArgumentError
                    with self.assertRaises(InvalidArgumentError):
                        responder.apply_pq_rekey_expanded(other_dk, wire2, policy=pol)

                    # Suite mismatch on activate -> InvalidArgumentError without consuming pending_rk2
                    other_pol = Policy.interop_xwing(min_key_epoch=1)
                    other_p, other_ch = SessionChannel.initiate(
                        other_bob.ek,
                        suite_id=Suite.INTEROP_XWING,
                        policy=other_pol,
                    )
                    with other_p:
                        other_resp, other_sh = SessionChannel.accept_expanded(
                            other_dk,
                            other_ch,
                            policy=other_pol,
                        )
                        other_init = other_p.finish(other_sh)
                    with other_init, other_resp:
                        with self.assertRaises(InvalidArgumentError):
                            other_init.activate_pq_rekey(pending_rk2)
                    self.assertFalse(pending_rk2.closed)

                    # Tampered rekey wire fails authentication
                    bad_wire = bytearray(wire2)
                    bad_wire[-1] ^= 0x01
                    with self.assertRaises(AuthenticationFailedError):
                        responder.apply_pq_rekey_expanded(bob_dk, bad_wire, policy=pol)

                    # Valid apply on responder + atomic activate on initiator
                    responder.apply_pq_rekey_expanded(bob_dk, wire2, policy=pol)
                    initiator.activate_pq_rekey(pending_rk2)
                    self.assertTrue(pending_rk2.closed)

                    # Re-activating consumed pending_rekey raises StreamStateViolationError
                    with self.assertRaises(StreamStateViolationError):
                        initiator.activate_pq_rekey(pending_rk2)

                self.assertEqual(initiator.pq_rekey_epoch, 1)
                self.assertEqual(responder.pq_rekey_epoch, 1)

                # Bidirectional frames work cleanly under PQ rekey epoch 1
                f1 = initiator.seal_frame(b"post-rekey-i2r")
                self.assertEqual(responder.open_frame(f1), b"post-rekey-i2r")
                f2 = responder.seal_frame(b"post-rekey-r2i")
                self.assertEqual(initiator.open_frame(f2), b"post-rekey-r2i")

    def test_session_lifecycle_errors_and_concurrent_close_safety(self) -> None:
        suite = Suite.INTEROP_XWING
        pol = Policy.interop_xwing(min_key_epoch=1)

        with kem_keygen(suite=suite, key_epoch=1) as bob, \
             ExpandedKemKey.from_keypair(bob) as bob_dk:
            # Tampered server_hello fails finish() and consumes/closes pending handle
            p_bad, ch_bad = SessionChannel.initiate(bob.ek, suite_id=suite, policy=pol)
            with p_bad:
                r_bad, sh_bad = SessionChannel.accept_expanded(bob_dk, ch_bad, policy=pol)
                r_bad.close()
                tampered_sh = bytearray(sh_bad)
                tampered_sh[-1] ^= 0xFF
                with self.assertRaises(AuthenticationFailedError):
                    p_bad.finish(tampered_sh)
                self.assertTrue(p_bad.closed)
                with self.assertRaises(StreamStateViolationError):
                    p_bad.finish(sh_bad)

            # Unfinished pending handle GC __del__ fallback
            p_gc, _ = SessionChannel.initiate(bob.ek, suite_id=suite, policy=pol)
            del p_gc
            gc.collect()

            # Concurrent seal/open/info/close on shared SessionChannel
            p_conc, ch_conc = SessionChannel.initiate(bob.ek, suite_id=suite, policy=pol)
            with p_conc:
                responder, sh_conc = SessionChannel.accept_expanded(bob_dk, ch_conc, policy=pol)
                initiator = p_conc.finish(sh_conc)

            pre_frames = [initiator.seal_frame(f"pre-{i}".encode("utf-8")) for i in range(12)]
            barrier = threading.Barrier(7)
            errors: list[BaseException] = []

            def seal_worker(idx: int) -> None:
                try:
                    barrier.wait(timeout=5)
                    buf = bytearray(256)
                    for step in range(10):
                        try:
                            initiator.seal_frame(f"w{idx}-{step}".encode("utf-8"))
                            initiator.seal_frame_into(b"into", buf)
                            _ = initiator.info()
                        except StreamStateViolationError:
                            pass
                except BaseException as exc:  # pragma: no cover
                    errors.append(exc)

            def open_worker(idx: int) -> None:
                try:
                    barrier.wait(timeout=5)
                    for step in range(len(pre_frames)):
                        try:
                            responder.open_frame(pre_frames[(idx + step) % len(pre_frames)])
                        except StreamStateViolationError:
                            pass
                except BaseException as exc:  # pragma: no cover
                    errors.append(exc)

            def close_worker() -> None:
                try:
                    barrier.wait(timeout=5)
                    initiator.close()
                    initiator.close()
                    responder.close()
                    responder.close()
                except BaseException as exc:  # pragma: no cover
                    errors.append(exc)

            threads = [
                *[threading.Thread(target=seal_worker, args=(i,)) for i in range(3)],
                *[threading.Thread(target=open_worker, args=(i,)) for i in range(3)],
                threading.Thread(target=close_worker),
            ]
            for t in threads:
                t.start()
            for t in threads:
                t.join(timeout=10)
                self.assertFalse(t.is_alive())
            self.assertEqual(errors, [])
            self.assertTrue(initiator.closed)
            self.assertTrue(responder.closed)
            with self.assertRaises(StreamStateViolationError):
                initiator.seal_frame(b"after-close")
            with self.assertRaises(StreamStateViolationError):
                responder.open_frame(pre_frames[0])
            with self.assertRaises(StreamStateViolationError):
                initiator.info()


class TestMerkleBatchSigned(unittest.TestCase):
    def test_merkle_batch_32_leaves_sovereign_and_xwing_verify_and_tamper(self) -> None:
        cases = [
            (Suite.SOVEREIGN_MAX_FRODO, Policy.sovereign_max, "0x0102"),
            (Suite.INTEROP_XWING, Policy.interop_xwing, "0x0201"),
        ]
        for suite, pol_factory, label in cases:
            with self.subTest(suite=label):
                pol = pol_factory(min_key_epoch=3)
                aad = f"merkle:aad:{label}".encode("utf-8")

                with sig_keygen(suite=suite, key_epoch=3) as alice, \
                     sig_keygen(suite=suite, key_epoch=3) as eve, \
                     PreparedSigKey.from_keypair(alice) as alice_prep:
                    mutable_leaf = bytearray(f"mutable-leaf-{label}".encode("utf-8"))
                    mutable_snapshot = bytes(mutable_leaf)
                    strided_backing = bytearray(b"a0b1c2d3e4f5")
                    strided_mv = memoryview(strided_backing)[::2]  # b"abcdef"

                    expected_messages: list[bytes] = [b"", mutable_snapshot, b"abcdef"] + [
                        f"leaf-{label}-{i}".encode("utf-8") for i in range(3, 32)
                    ]

                    def leaf_gen():
                        yield b""
                        yield mutable_leaf
                        yield strided_mv
                        for i in range(3, 32):
                            yield f"leaf-{label}-{i}".encode("utf-8")

                    batch = merkle_sign_batch_prepared(
                        alice_prep,
                        leaf_gen(),
                        policy=pol,
                        aad=aad,
                    )
                    # Mutating original caller buffer after sign_prepared must not affect batch
                    mutable_leaf[:] = b"Z" * len(mutable_leaf)
                    strided_mv.release()

                    with batch:
                        self.assertIsInstance(batch, MerkleBatch)
                        self.assertEqual(batch.leaf_count(), 32)
                        self.assertEqual(len(batch), 32)
                        header_wire = batch.header_wire()
                        hdr = inspect_header(header_wire)
                        self.assertEqual(hdr.suite_id, suite)
                        self.assertEqual(hdr.envelope_type, EnvelopeType.MERKLE_BATCH_SIGNED)
                        self.assertEqual(hdr.key_epoch, 3)

                        # Wrong signer VK, wrong AAD, tampered header rejected
                        with self.assertRaises(AuthenticationFailedError):
                            merkle_verify_header(eve.vk, header_wire, suite_id=suite, policy=pol, aad=aad)
                        with self.assertRaises(AuthenticationFailedError):
                            merkle_verify_header(
                                alice.vk,
                                header_wire,
                                suite_id=suite,
                                policy=pol,
                                aad=b"wrong-aad",
                            )
                        tampered_hdr = bytearray(header_wire)
                        tampered_hdr[-1] ^= 0x01
                        with self.assertRaises(AuthenticationFailedError):
                            VerifiedMerkleRoot.verify_header(
                                alice.vk,
                                tampered_hdr,
                                suite_id=suite,
                                policy=pol,
                                aad=aad,
                            )

                        with merkle_verify_header(
                            alice.vk,
                            header_wire,
                            suite_id=suite,
                            policy=pol,
                            aad=aad,
                        ) as verified_root:
                            self.assertIsInstance(verified_root, VerifiedMerkleRoot)
                            proofs = [batch.extract_proof(i) for i in range(32)]
                            for idx, (msg, proof) in enumerate(zip(expected_messages, proofs)):
                                verified_root.verify_item_proof(msg, proof)
                                if idx == 1:
                                    # Mutated message rejected
                                    with self.assertRaises(AuthenticationFailedError):
                                        verified_root.verify_item_proof(mutable_leaf, proof)

                            # Swapped proof/message pair rejected
                            with self.assertRaises(AuthenticationFailedError):
                                verified_root.verify_item_proof(expected_messages[0], proofs[1])

                            # Tampered proof byte rejected
                            bad_proof = bytearray(proofs[5])
                            bad_proof[-1] ^= 0xFF
                            with self.assertRaises(AuthenticationFailedError):
                                verified_root.verify_item_proof(expected_messages[5], bad_proof)

    def test_merkle_batch_validation_errors_and_concurrent_close_safety(self) -> None:
        suite = Suite.INTEROP_XWING
        pol = Policy.interop_xwing(min_key_epoch=1)

        with sig_keygen(suite=suite, key_epoch=1) as alice, \
             PreparedSigKey.from_keypair(alice) as alice_prep:
            # Empty messages -> InvalidArgumentError
            with self.assertRaises(InvalidArgumentError):
                MerkleBatch.sign_prepared(alice_prep, [], policy=pol)

            # Passing raw bytes/str directly instead of iterable of buffers -> TypeError
            with self.assertRaises(TypeError):
                MerkleBatch.sign_prepared(alice_prep, b"not-a-list", policy=pol)  # type: ignore[arg-type]
            with self.assertRaises(TypeError):
                MerkleBatch.sign_prepared(alice_prep, "not-a-list", policy=pol)  # type: ignore[arg-type]

            # Over-limit leaf count stops early with InvalidArgumentError
            def exploding_leaves():
                for _ in range(MAX_MERKLE_BATCH_LEAVES + 1):
                    yield b"x"
                raise AssertionError("sign_prepared must reject > MAX_MERKLE_BATCH_LEAVES early")

            with self.assertRaises(InvalidArgumentError):
                MerkleBatch.sign_prepared(alice_prep, exploding_leaves(), policy=pol)

            # Suite mismatch between signer_key and explicit suite_id -> InvalidArgumentError
            with self.assertRaises(InvalidArgumentError):
                MerkleBatch.sign_prepared(
                    alice_prep,
                    [b"msg"],
                    suite_id=Suite.SOVEREIGN_MAX_FRODO,
                    policy=Policy.sovereign_max(),
                )

            # Invalid signer_key type -> TypeError
            with self.assertRaises(TypeError):
                MerkleBatch.sign_prepared(alice, [b"msg"], policy=pol)  # type: ignore[arg-type]

            # Empty sender_vk -> MalformedHeaderError (not NullPointerError)
            batch = MerkleBatch.sign_prepared(alice_prep, [b"m0", b"m1", b"m2"], policy=pol)
            hdr = batch.header_wire()
            with self.assertRaises(MalformedHeaderError):
                VerifiedMerkleRoot.verify_header(b"", hdr, suite_id=suite, policy=pol)

            # Out-of-range leaf_index -> InvalidArgumentError / TypeError
            with self.assertRaises(InvalidArgumentError):
                batch.extract_proof(-1)
            with self.assertRaises(InvalidArgumentError):
                batch.extract_proof(3)
            with self.assertRaises(TypeError):
                batch.extract_proof(True)  # type: ignore[arg-type]

            # Concurrent extract_proof / verify_item_proof + close()
            root = VerifiedMerkleRoot.verify_header(alice.vk, hdr, suite_id=suite, policy=pol)
            p0 = batch.extract_proof(0)
            barrier = threading.Barrier(5)
            errors: list[BaseException] = []

            def batch_worker() -> None:
                try:
                    barrier.wait(timeout=5)
                    for _ in range(10):
                        try:
                            _ = batch.extract_proof(0)
                            _ = len(batch)
                        except RuntimeError:
                            pass
                except BaseException as exc:  # pragma: no cover
                    errors.append(exc)

            def root_worker() -> None:
                try:
                    barrier.wait(timeout=5)
                    for _ in range(10):
                        try:
                            root.verify_item_proof(b"m0", p0)
                        except RuntimeError:
                            pass
                except BaseException as exc:  # pragma: no cover
                    errors.append(exc)

            def closer() -> None:
                try:
                    barrier.wait(timeout=5)
                    batch.close()
                    batch.close()
                    root.close()
                    root.close()
                except BaseException as exc:  # pragma: no cover
                    errors.append(exc)

            threads = [
                threading.Thread(target=batch_worker),
                threading.Thread(target=batch_worker),
                threading.Thread(target=root_worker),
                threading.Thread(target=root_worker),
                threading.Thread(target=closer),
            ]
            for t in threads:
                t.start()
            for t in threads:
                t.join(timeout=10)
                self.assertFalse(t.is_alive())
            self.assertEqual(errors, [])
            self.assertTrue(batch.closed)
            self.assertTrue(root.closed)
            with self.assertRaises(RuntimeError):
                batch.header_wire()
            with self.assertRaises(RuntimeError):
                _ = len(batch)
            with self.assertRaises(RuntimeError):
                root.verify_item_proof(b"m0", p0)

        # Closed PreparedSigKey raises RuntimeError
        with self.assertRaises(RuntimeError):
            MerkleBatch.sign_prepared(alice_prep, [b"after-close"], policy=pol)


class TestProductionV1AllowlistPresets(unittest.TestCase):
    def test_production_v1_presets_enforce_suite_and_envelope_allowlist(self) -> None:
        prod_sov = Policy.production_v1_sovereign(min_key_epoch=1)
        prod_sov_sig = Policy.production_v1_sovereign(min_key_epoch=1, require_sender_signature=True)
        prod_compact = Policy.production_v1_compact(min_key_epoch=1)
        prod_compact_sig = Policy.production_v1_compact(min_key_epoch=1, require_sender_signature=True)
        prod_any = Policy.production_v1_any(min_key_epoch=1)
        prod_any_sig = Policy.production_v1_any(min_key_epoch=1, require_sender_signature=True)

        self.assertEqual(prod_sov.preset, PolicyPreset.PRODUCTION_V1_SOVEREIGN)
        self.assertEqual(prod_compact.preset, PolicyPreset.PRODUCTION_V1_COMPACT)
        self.assertEqual(prod_any.preset, PolicyPreset.PRODUCTION_V1_ANY)

        msg = b"ctqc.prod.v1 python allowlist payload"
        aad = b"prod-v1:py"

        def assert_v1_core_ops_allowed(suite: Suite, pol: Policy, pol_sig: Policy) -> None:
            with kem_keygen(suite=suite, key_epoch=2) as recip, \
                 sig_keygen(suite=suite, key_epoch=2) as sender:
                # 0x01 SingleRecip (StE)
                env1 = seal(
                    recip.ek,
                    msg,
                    aad=aad,
                    suite=suite,
                    policy=pol_sig,
                    sender_sk_seed=sender.sk_seed,
                    sender_epoch=2,
                )
                pt1 = open_envelope(
                    recip.sk_seed,
                    env1,
                    aad=aad,
                    recipient_epoch=2,
                    suite=suite,
                    policy=pol_sig,
                    expected_sender_vk=sender.vk,
                )
                self.assertEqual(pt1, msg)

                # 0x02 MultiRecip
                env2 = multi_seal(
                    [recip.ek],
                    msg,
                    aad=aad,
                    recipient_mode=RecipientMode.ROUTING_HINT,
                    suite=suite,
                    policy=pol,
                )
                pt2 = multi_open(
                    recip.sk_seed,
                    env2,
                    aad=aad,
                    recipient_epoch=2,
                    suite=suite,
                    policy=pol,
                )
                self.assertEqual(pt2, msg)

                # 0x03 Signed
                env3 = sign(
                    sender.sk_seed,
                    msg,
                    aad=aad,
                    detached=False,
                    sender_epoch=2,
                    suite=suite,
                    policy=pol,
                )
                recovered = verify(sender.vk, env3, aad=aad, suite=suite, policy=pol)
                self.assertEqual(recovered, msg)

                # 0x04 StreamChunk
                with StreamSealer(recip.ek, aad=aad, suite=suite, policy=pol) as sealer:
                    chunk = sealer.seal_chunk(msg, is_final=True)
                with StreamOpener(
                    recip.sk_seed,
                    aad=aad,
                    recipient_epoch=2,
                    suite=suite,
                    policy=pol,
                ) as opener:
                    self.assertEqual(opener.open_chunk(chunk), msg)
                    opener.finish()

        # 1. Positive checks across 0x01-0x04
        assert_v1_core_ops_allowed(Suite.SOVEREIGN_MAX_FRODO, prod_sov, prod_sov_sig)
        assert_v1_core_ops_allowed(Suite.INTEROP_XWING, prod_compact, prod_compact_sig)
        assert_v1_core_ops_allowed(Suite.SOVEREIGN_MAX_FRODO, prod_any, prod_any_sig)
        assert_v1_core_ops_allowed(Suite.INTEROP_XWING, prod_any, prod_any_sig)

        # 2. Suite rejections across 0x01-0x04
        def assert_suite_rejected(suite: Suite, pol: Policy) -> None:
            with kem_keygen(suite=suite, key_epoch=2) as recip, \
                 sig_keygen(suite=suite, key_epoch=2) as sender:
                with self.assertRaises(PolicyViolationError) as err1:
                    seal(recip.ek, msg, aad=aad, suite=suite, policy=pol)
                self.assertEqual(err1.exception.status_code, StatusCode.POLICY_VIOLATION)

                with self.assertRaises(PolicyViolationError):
                    multi_seal([recip.ek], msg, aad=aad, suite=suite, policy=pol)

                with self.assertRaises(PolicyViolationError):
                    sign(sender.sk_seed, msg, aad=aad, sender_epoch=2, suite=suite, policy=pol)

                with self.assertRaises(PolicyViolationError):
                    StreamSealer(recip.ek, aad=aad, suite=suite, policy=pol)

                with self.assertRaises(PolicyViolationError):
                    StreamOpener(recip.sk_seed, aad=aad, recipient_epoch=2, suite=suite, policy=pol)

        for blocked in (
            Suite.SOVEREIGN_TURBO_MRAE,
            Suite.SOVEREIGN_TURBO_SW_MRAE,
            Suite.SOVEREIGN_STREAM_AEGIS,
            Suite.SOVEREIGN_MAX_HQC,
            Suite.SOVEREIGN_BALANCED,
            Suite.INTEROP_XWING,
            Suite.CNSA2_STRICT,
        ):
            with self.subTest(preset="PRODUCTION_V1_SOVEREIGN", blocked=hex(blocked)):
                assert_suite_rejected(blocked, prod_sov)

        for blocked in (
            Suite.SOVEREIGN_MAX_FRODO,
            Suite.SOVEREIGN_TURBO_MRAE,
            Suite.SOVEREIGN_TURBO_SW_MRAE,
            Suite.SOVEREIGN_STREAM_AEGIS,
            Suite.SOVEREIGN_MAX_HQC,
            Suite.SOVEREIGN_BALANCED,
            Suite.CNSA2_STRICT,
        ):
            with self.subTest(preset="PRODUCTION_V1_COMPACT", blocked=hex(blocked)):
                assert_suite_rejected(blocked, prod_compact)

        for blocked in (
            Suite.SOVEREIGN_TURBO_MRAE,
            Suite.SOVEREIGN_TURBO_SW_MRAE,
            Suite.SOVEREIGN_STREAM_AEGIS,
            Suite.SOVEREIGN_MAX_HQC,
            Suite.SOVEREIGN_BALANCED,
            Suite.CNSA2_STRICT,
        ):
            with self.subTest(preset="PRODUCTION_V1_ANY", blocked=hex(blocked)):
                assert_suite_rejected(blocked, prod_any)

        # 3. 0x05 SessionChannel and 0x07 MerkleBatchSigned MUST be rejected by ALL production_v1_*
        #    presets even on approved v1.0 suites (0x0102 and 0x0201).
        for suite, v03_pol in (
            (Suite.SOVEREIGN_MAX_FRODO, Policy.sovereign_max(min_key_epoch=1)),
            (Suite.INTEROP_XWING, Policy.interop_xwing(min_key_epoch=1)),
        ):
            with kem_keygen(suite=suite, key_epoch=2) as resp, \
                 expand_kem_key(suite, resp.sk_seed, epoch=2) as resp_dk, \
                 sig_keygen(suite=suite, key_epoch=2) as signer, \
                 prepare_sig_key(suite, signer.sk_seed, epoch=2) as signer_prep:
                pending, valid_ch = session_initiate(resp.ek, suite_id=suite, policy=v03_pol, aad=aad)
                with pending:
                    resp_chan, valid_sh = session_accept_expanded(
                        resp_dk,
                        valid_ch,
                        suite_id=suite,
                        policy=v03_pol,
                        aad=aad,
                    )
                    init_chan = pending.finish(valid_sh)
                with init_chan, resp_chan:
                    rekey_pending, valid_rekey = init_chan.initiate_pq_rekey(resp.ek, policy=v03_pol)
                    rekey_pending.close()
                    init_chan.cancel_pending_pq_rekey()

                    with merkle_sign_batch_prepared(
                        signer_prep,
                        [msg],
                        suite_id=suite,
                        policy=v03_pol,
                        aad=aad,
                    ) as valid_batch:
                        valid_merkle_hdr = valid_batch.header_wire()

                    for prod_pol in (prod_sov, prod_compact, prod_any):
                        with self.subTest(suite=hex(suite), preset=prod_pol.preset.name):
                            with self.assertRaises(PolicyViolationError):
                                session_initiate(resp.ek, suite_id=suite, policy=prod_pol, aad=aad)
                            with self.assertRaises(PolicyViolationError):
                                session_accept_expanded(
                                    resp_dk,
                                    valid_ch,
                                    suite_id=suite,
                                    policy=prod_pol,
                                    aad=aad,
                                )
                            with self.assertRaises(PolicyViolationError):
                                init_chan.initiate_pq_rekey(resp.ek, policy=prod_pol)
                            with self.assertRaises(PolicyViolationError):
                                resp_chan.apply_pq_rekey_expanded(
                                    resp_dk,
                                    valid_rekey,
                                    policy=prod_pol,
                                )
                            with self.assertRaises(PolicyViolationError):
                                merkle_sign_batch_prepared(
                                    signer_prep,
                                    [msg],
                                    suite_id=suite,
                                    policy=prod_pol,
                                    aad=aad,
                                )
                            with self.assertRaises(PolicyViolationError):
                                merkle_verify_header(
                                    signer.vk,
                                    valid_merkle_hdr,
                                    suite_id=suite,
                                    policy=prod_pol,
                                    aad=aad,
                                )


if __name__ == "__main__":
    unittest.main()
