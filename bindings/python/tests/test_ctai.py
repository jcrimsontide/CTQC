"""Comprehensive test suite for the CTQC Python SDK."""

from __future__ import annotations

import array
import ctypes
import gc
import os
import threading
import unittest
from pathlib import Path
from unittest import mock

import ctqc as ctai
from ctqc import (
    AuthenticationFailedError,
    CtaiError,
    EnvelopeType,
    FLAG_ATTACHED_SIG,
    FLAG_DETACHED_SIG,
    FLAG_NONE,
    InvalidArgumentError,
    InvalidKeyLengthError,
    KeyEpochExpiredError,
    MalformedHeaderError,
    Policy,
    PolicyPreset,
    PolicyViolationError,
    RecipientMode,
    SEED_BYTES,
    StatusCode,
    StreamOpener,
    StreamSealer,
    StreamStateViolationError,
    Suite,
    inspect_header,
    kem_keygen,
    multi_open,
    multi_seal,
    open_envelope,
    seal,
    sig_keygen,
    sign,
    status_message,
    verify,
    version,
)
from ctqc._ffi import (
    CArgScope,
    CtaiBuffer,
    CtaiByteSlice,
    CtaiHeaderInfo,
    CtaiPolicy,
    _WipeableCBuffer,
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


if __name__ == "__main__":
    unittest.main()
