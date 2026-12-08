//! Comprehensive integration, ABI layout, security, and negative tests for `ctai-ffi`.

#![allow(unsafe_code)]

use core::ffi::CStr;
use core::mem::{align_of, offset_of, size_of};
use core::ptr;

use ctai_ffi::{
    CTAI_ENV_MULTI_RECIP, CTAI_ENV_SIGNED, CTAI_ENV_SINGLE_RECIP, CTAI_ENV_STREAM_CHUNK,
    CTAI_ERR_AUTHENTICATION_FAILED, CTAI_ERR_BUFFER_TOO_SMALL, CTAI_ERR_ENTROPY_FAILURE,
    CTAI_ERR_FAULT_DETECTED, CTAI_ERR_INTERNAL_PANIC, CTAI_ERR_INVALID_ARGUMENT,
    CTAI_ERR_INVALID_KEY_LENGTH, CTAI_ERR_KEY_EPOCH_EXPIRED, CTAI_ERR_MALFORMED_HEADER,
    CTAI_ERR_NULL_POINTER, CTAI_ERR_POLICY_VIOLATION, CTAI_ERR_STREAM_STATE_VIOLATION,
    CTAI_FLAG_ATTACHED_SIG, CTAI_FLAG_DETACHED_SIG, CTAI_OK, CTAI_POLICY_CNSA2_STRICT_OPT_IN,
    CTAI_POLICY_INTEROP_XWING, CTAI_POLICY_SOVEREIGN_BALANCED_NON_MRAE, CTAI_POLICY_SOVEREIGN_MAX,
    CTAI_POLICY_SOVEREIGN_MAX_NON_LATTICE, CTAI_RECIPIENT_ANONYMOUS, CTAI_RECIPIENT_ROUTING_HINT,
    CTAI_SEED_BYTES, CTAI_SUITE_CNSA2_STRICT, CTAI_SUITE_DEFAULT, CTAI_SUITE_INTEROP_XWING,
    CTAI_SUITE_SOVEREIGN_BALANCED, CTAI_SUITE_SOVEREIGN_MAX_FRODO, CTAI_SUITE_SOVEREIGN_MAX_HQC,
    CtaiBuffer, CtaiByteSlice, CtaiExpandedKemKey, CtaiHeaderInfo, CtaiPolicy, CtaiPreparedSigKey,
    CtaiStreamOpener, CtaiStreamSealer, ctai_buffer_free, ctai_inspect_header, ctai_kem_key_expand,
    ctai_kem_key_expand_cached_matrix_a, ctai_kem_key_free, ctai_kem_keygen, ctai_multi_open,
    ctai_multi_open_expanded, ctai_multi_seal, ctai_multi_seal_prepared, ctai_open,
    ctai_open_batch_expanded, ctai_open_expanded, ctai_seal, ctai_seal_prepared, ctai_sig_key_free,
    ctai_sig_key_prepare, ctai_sig_keygen, ctai_sign, ctai_sign_prepared, ctai_status_message,
    ctai_stream_opener_finish, ctai_stream_opener_free, ctai_stream_opener_new,
    ctai_stream_opener_new_expanded, ctai_stream_opener_open_chunk,
    ctai_stream_opener_open_chunk_into, ctai_stream_sealer_free, ctai_stream_sealer_new,
    ctai_stream_sealer_seal_chunk, ctai_stream_sealer_seal_chunk_into, ctai_verify,
    ctai_verify_batch, ctai_version,
};

struct OwnedBuf(CtaiBuffer);

impl OwnedBuf {
    fn new() -> Self {
        Self(CtaiBuffer::empty())
    }

    fn as_slice(&self) -> &[u8] {
        if self.0.ptr.is_null() || self.0.len == 0 {
            &[]
        } else {
            unsafe { core::slice::from_raw_parts(self.0.ptr, self.0.len) }
        }
    }

    fn as_mut_slice(&mut self) -> &mut [u8] {
        if self.0.ptr.is_null() || self.0.len == 0 {
            &mut []
        } else {
            unsafe { core::slice::from_raw_parts_mut(self.0.ptr, self.0.len) }
        }
    }

    fn as_byte_slice(&self) -> CtaiByteSlice {
        CtaiByteSlice {
            ptr: self.0.ptr,
            len: self.0.len,
        }
    }
}

impl Drop for OwnedBuf {
    fn drop(&mut self) {
        unsafe { ctai_buffer_free(&mut self.0) };
    }
}

const fn policy(preset: u32, min_key_epoch: u32, require_sender_signature: u8) -> CtaiPolicy {
    CtaiPolicy {
        preset,
        min_key_epoch,
        require_sender_signature,
        _reserved: [0; 3],
    }
}

#[test]
fn abi_struct_layouts_and_metadata_strings_match_header() {
    assert_eq!(CTAI_SUITE_DEFAULT, CTAI_SUITE_SOVEREIGN_MAX_FRODO);
    assert_eq!(CTAI_FLAG_ATTACHED_SIG, 0x0004);
    assert_eq!(CTAI_FLAG_DETACHED_SIG, 0x0001);
    assert_eq!(CTAI_SEED_BYTES, 64);

    assert_eq!(size_of::<CtaiBuffer>(), 3 * size_of::<usize>());
    assert_eq!(offset_of!(CtaiBuffer, ptr), 0);
    assert_eq!(offset_of!(CtaiBuffer, len), size_of::<usize>());
    assert_eq!(offset_of!(CtaiBuffer, cap), 2 * size_of::<usize>());

    assert_eq!(size_of::<CtaiByteSlice>(), 2 * size_of::<usize>());
    assert_eq!(offset_of!(CtaiByteSlice, ptr), 0);
    assert_eq!(offset_of!(CtaiByteSlice, len), size_of::<usize>());

    assert_eq!(size_of::<CtaiPolicy>(), 12);
    assert_eq!(align_of::<CtaiPolicy>(), 4);
    assert_eq!(offset_of!(CtaiPolicy, preset), 0);
    assert_eq!(offset_of!(CtaiPolicy, min_key_epoch), 4);
    assert_eq!(offset_of!(CtaiPolicy, require_sender_signature), 8);
    assert_eq!(offset_of!(CtaiPolicy, _reserved), 9);

    assert_eq!(size_of::<CtaiHeaderInfo>(), 12);
    assert_eq!(align_of::<CtaiHeaderInfo>(), 4);
    assert_eq!(offset_of!(CtaiHeaderInfo, suite_id), 0);
    assert_eq!(offset_of!(CtaiHeaderInfo, envelope_type), 2);
    assert_eq!(offset_of!(CtaiHeaderInfo, _pad0), 3);
    assert_eq!(offset_of!(CtaiHeaderInfo, flags), 4);
    assert_eq!(offset_of!(CtaiHeaderInfo, _pad1), 6);
    assert_eq!(offset_of!(CtaiHeaderInfo, key_epoch), 8);

    let ver_ptr = ctai_version();
    assert!(!ver_ptr.is_null());
    let ver = unsafe { CStr::from_ptr(ver_ptr) }.to_str();
    assert_eq!(ver, Ok(env!("CARGO_PKG_VERSION")));

    for code in [
        CTAI_OK,
        CTAI_ERR_AUTHENTICATION_FAILED,
        CTAI_ERR_POLICY_VIOLATION,
        CTAI_ERR_KEY_EPOCH_EXPIRED,
        CTAI_ERR_MALFORMED_HEADER,
        CTAI_ERR_INVALID_KEY_LENGTH,
        CTAI_ERR_STREAM_STATE_VIOLATION,
        CTAI_ERR_ENTROPY_FAILURE,
        CTAI_ERR_FAULT_DETECTED,
        CTAI_ERR_NULL_POINTER,
        CTAI_ERR_INVALID_ARGUMENT,
        CTAI_ERR_INTERNAL_PANIC,
        -999,
    ] {
        let msg_ptr = ctai_status_message(code);
        assert!(!msg_ptr.is_null());
        let msg = unsafe { CStr::from_ptr(msg_ptr) }.to_str();
        assert!(matches!(msg, Ok(s) if !s.is_empty()));
    }
}

#[test]
fn buffer_free_handles_null_empty_and_double_free() {
    unsafe { ctai_buffer_free(ptr::null_mut()) };

    let mut empty = CtaiBuffer::empty();
    unsafe { ctai_buffer_free(&mut empty) };
    assert!(empty.ptr.is_null());
    assert_eq!(empty.len, 0);
    assert_eq!(empty.cap, 0);

    let mut sk = [0u8; CTAI_SEED_BYTES];
    let mut ek = CtaiBuffer::empty();
    assert_eq!(
        unsafe { ctai_kem_keygen(CTAI_SUITE_INTEROP_XWING, 1, sk.as_mut_ptr(), &mut ek) },
        CTAI_OK
    );
    assert!(!ek.ptr.is_null());
    assert!(ek.len > 0);
    assert!(ek.cap >= ek.len);

    unsafe { ctai_buffer_free(&mut ek) };
    assert!(ek.ptr.is_null());
    assert_eq!(ek.len, 0);
    assert_eq!(ek.cap, 0);

    // Double free is a guaranteed safe no-op
    unsafe { ctai_buffer_free(&mut ek) };
    assert!(ek.ptr.is_null());
}

#[test]
fn all_five_suites_single_recip_seal_open_ste_and_header_inspect() {
    let cases = [
        (
            CTAI_SUITE_SOVEREIGN_MAX_HQC,
            CTAI_POLICY_SOVEREIGN_MAX_NON_LATTICE,
        ),
        (CTAI_SUITE_SOVEREIGN_MAX_FRODO, CTAI_POLICY_SOVEREIGN_MAX),
        (
            CTAI_SUITE_SOVEREIGN_BALANCED,
            CTAI_POLICY_SOVEREIGN_BALANCED_NON_MRAE,
        ),
        (CTAI_SUITE_INTEROP_XWING, CTAI_POLICY_INTEROP_XWING),
        (CTAI_SUITE_CNSA2_STRICT, CTAI_POLICY_CNSA2_STRICT_OPT_IN),
    ];

    for (suite_id, preset) in cases {
        let mut recip_sk = [0u8; CTAI_SEED_BYTES];
        let mut recip_ek = OwnedBuf::new();
        assert_eq!(
            unsafe { ctai_kem_keygen(suite_id, 5, recip_sk.as_mut_ptr(), &mut recip_ek.0) },
            CTAI_OK
        );

        let mut sender_sk = [0u8; CTAI_SEED_BYTES];
        let mut sender_vk = OwnedBuf::new();
        assert_eq!(
            unsafe { ctai_sig_keygen(suite_id, 5, sender_sk.as_mut_ptr(), &mut sender_vk.0) },
            CTAI_OK
        );

        let pol = policy(preset, 1, 0);
        let msg = b"CTAI FFI single-recipient payload";
        let aad = b"ctai-ffi:single";

        // 1. Anonymous seal/open
        let mut env = OwnedBuf::new();
        assert_eq!(
            unsafe {
                ctai_seal(
                    suite_id,
                    &pol,
                    recip_ek.0.ptr,
                    recip_ek.0.len,
                    ptr::null(),
                    0,
                    msg.as_ptr(),
                    msg.len(),
                    aad.as_ptr(),
                    aad.len(),
                    &mut env.0,
                )
            },
            CTAI_OK
        );

        let mut info = CtaiHeaderInfo::zeroed();
        assert_eq!(
            unsafe { ctai_inspect_header(env.0.ptr, env.0.len, &mut info) },
            CTAI_OK
        );
        assert_eq!(info.suite_id, suite_id);
        assert_eq!(info.envelope_type, CTAI_ENV_SINGLE_RECIP);
        assert_eq!(info.flags, 0);
        assert_eq!(info.key_epoch, 5);
        assert_eq!(info._pad0, 0);
        assert_eq!(info._pad1, 0);

        let mut pt = OwnedBuf::new();
        assert_eq!(
            unsafe {
                ctai_open(
                    suite_id,
                    &pol,
                    recip_sk.as_ptr(),
                    5,
                    ptr::null(),
                    0,
                    env.0.ptr,
                    env.0.len,
                    aad.as_ptr(),
                    aad.len(),
                    &mut pt.0,
                )
            },
            CTAI_OK
        );
        assert_eq!(pt.as_slice(), msg);

        // Tampered AAD rejected
        let mut bad_pt = OwnedBuf::new();
        bad_pt.0.len = 999; // ensure error initializes to empty
        let wrong_aad = b"wrong-aad";
        assert_eq!(
            unsafe {
                ctai_open(
                    suite_id,
                    &pol,
                    recip_sk.as_ptr(),
                    5,
                    ptr::null(),
                    0,
                    env.0.ptr,
                    env.0.len,
                    wrong_aad.as_ptr(),
                    wrong_aad.len(),
                    &mut bad_pt.0,
                )
            },
            CTAI_ERR_AUTHENTICATION_FAILED
        );
        assert!(bad_pt.0.ptr.is_null());
        assert_eq!(bad_pt.0.len, 0);
        assert_eq!(bad_pt.0.cap, 0);

        // Unsigned downgrade rejected when require_sender_signature == 1
        let sig_pol = policy(preset, 1, 1);
        assert_eq!(
            unsafe {
                ctai_open(
                    suite_id,
                    &sig_pol,
                    recip_sk.as_ptr(),
                    5,
                    sender_vk.0.ptr,
                    sender_vk.0.len,
                    env.0.ptr,
                    env.0.len,
                    aad.as_ptr(),
                    aad.len(),
                    &mut bad_pt.0,
                )
            },
            CTAI_ERR_POLICY_VIOLATION
        );

        // 2. StE signed seal/open
        let mut signed_env = OwnedBuf::new();
        assert_eq!(
            unsafe {
                ctai_seal(
                    suite_id,
                    &sig_pol,
                    recip_ek.0.ptr,
                    recip_ek.0.len,
                    sender_sk.as_ptr(),
                    5,
                    msg.as_ptr(),
                    msg.len(),
                    aad.as_ptr(),
                    aad.len(),
                    &mut signed_env.0,
                )
            },
            CTAI_OK
        );
        assert_eq!(
            unsafe { ctai_inspect_header(signed_env.0.ptr, signed_env.0.len, &mut info) },
            CTAI_OK
        );
        assert_eq!(info.flags, CTAI_FLAG_ATTACHED_SIG);

        let mut signed_pt = OwnedBuf::new();
        assert_eq!(
            unsafe {
                ctai_open(
                    suite_id,
                    &sig_pol,
                    recip_sk.as_ptr(),
                    5,
                    sender_vk.0.ptr,
                    sender_vk.0.len,
                    signed_env.0.ptr,
                    signed_env.0.len,
                    aad.as_ptr(),
                    aad.len(),
                    &mut signed_pt.0,
                )
            },
            CTAI_OK
        );
        assert_eq!(signed_pt.as_slice(), msg);

        // Missing expected_sender_vk on StE envelope rejected with PolicyViolation
        assert_eq!(
            unsafe {
                ctai_open(
                    suite_id,
                    &pol,
                    recip_sk.as_ptr(),
                    5,
                    ptr::null(),
                    0,
                    signed_env.0.ptr,
                    signed_env.0.len,
                    aad.as_ptr(),
                    aad.len(),
                    &mut bad_pt.0,
                )
            },
            CTAI_ERR_POLICY_VIOLATION
        );

        // Empty plaintext & empty AAD via (NULL, 0)
        let mut empty_env = OwnedBuf::new();
        assert_eq!(
            unsafe {
                ctai_seal(
                    suite_id,
                    &pol,
                    recip_ek.0.ptr,
                    recip_ek.0.len,
                    ptr::null(),
                    0,
                    ptr::null(),
                    0,
                    ptr::null(),
                    0,
                    &mut empty_env.0,
                )
            },
            CTAI_OK
        );
        let mut empty_pt = OwnedBuf::new();
        assert_eq!(
            unsafe {
                ctai_open(
                    suite_id,
                    &pol,
                    recip_sk.as_ptr(),
                    5,
                    ptr::null(),
                    0,
                    empty_env.0.ptr,
                    empty_env.0.len,
                    ptr::null(),
                    0,
                    &mut empty_pt.0,
                )
            },
            CTAI_OK
        );
        assert!(empty_pt.0.ptr.is_null());
        assert_eq!(empty_pt.as_slice(), b"");
    }
}

#[test]
fn multi_recipient_routing_hint_anonymous_outsider_and_cnsa_forbidden() {
    let suite = CTAI_SUITE_INTEROP_XWING;
    let pol = policy(CTAI_POLICY_INTEROP_XWING, 1, 0);

    let mut sk1 = [0u8; CTAI_SEED_BYTES];
    let mut sk2 = [0u8; CTAI_SEED_BYTES];
    let mut sk3 = [0u8; CTAI_SEED_BYTES];
    let mut eve_sk = [0u8; CTAI_SEED_BYTES];
    let mut ek1 = OwnedBuf::new();
    let mut ek2 = OwnedBuf::new();
    let mut ek3 = OwnedBuf::new();
    let mut eve_ek = OwnedBuf::new();

    for (sk, ek) in [
        (&mut sk1, &mut ek1),
        (&mut sk2, &mut ek2),
        (&mut sk3, &mut ek3),
        (&mut eve_sk, &mut eve_ek),
    ] {
        assert_eq!(
            unsafe { ctai_kem_keygen(suite, 2, sk.as_mut_ptr(), &mut ek.0) },
            CTAI_OK
        );
    }

    let mut sender_sk = [0u8; CTAI_SEED_BYTES];
    let mut sender_vk = OwnedBuf::new();
    assert_eq!(
        unsafe { ctai_sig_keygen(suite, 2, sender_sk.as_mut_ptr(), &mut sender_vk.0) },
        CTAI_OK
    );

    let recips = [
        ek1.as_byte_slice(),
        ek2.as_byte_slice(),
        ek3.as_byte_slice(),
    ];
    let msg = b"multi-recipient broadcast secret";
    let aad = b"group:alpha";

    for mode in [CTAI_RECIPIENT_ROUTING_HINT, CTAI_RECIPIENT_ANONYMOUS] {
        let mut env = OwnedBuf::new();
        assert_eq!(
            unsafe {
                ctai_multi_seal(
                    suite,
                    &pol,
                    recips.as_ptr(),
                    recips.len(),
                    mode,
                    sender_sk.as_ptr(),
                    2,
                    msg.as_ptr(),
                    msg.len(),
                    aad.as_ptr(),
                    aad.len(),
                    &mut env.0,
                )
            },
            CTAI_OK
        );

        let mut info = CtaiHeaderInfo::zeroed();
        assert_eq!(
            unsafe { ctai_inspect_header(env.0.ptr, env.0.len, &mut info) },
            CTAI_OK
        );
        assert_eq!(info.envelope_type, CTAI_ENV_MULTI_RECIP);
        assert_eq!(info.flags, CTAI_FLAG_ATTACHED_SIG);

        for sk in [&sk1, &sk2, &sk3] {
            let mut pt = OwnedBuf::new();
            assert_eq!(
                unsafe {
                    ctai_multi_open(
                        suite,
                        &pol,
                        sk.as_ptr(),
                        2,
                        sender_vk.0.ptr,
                        sender_vk.0.len,
                        env.0.ptr,
                        env.0.len,
                        aad.as_ptr(),
                        aad.len(),
                        &mut pt.0,
                    )
                },
                CTAI_OK
            );
            assert_eq!(pt.as_slice(), msg);
        }

        let mut eve_pt = OwnedBuf::new();
        assert_eq!(
            unsafe {
                ctai_multi_open(
                    suite,
                    &pol,
                    eve_sk.as_ptr(),
                    2,
                    sender_vk.0.ptr,
                    sender_vk.0.len,
                    env.0.ptr,
                    env.0.len,
                    aad.as_ptr(),
                    aad.len(),
                    &mut eve_pt.0,
                )
            },
            CTAI_ERR_AUTHENTICATION_FAILED
        );
        assert!(eve_pt.0.ptr.is_null());
    }

    // Duplicate recipient rejected
    let dup_recips = [ek1.as_byte_slice(), ek1.as_byte_slice()];
    let mut dup_env = OwnedBuf::new();
    assert_eq!(
        unsafe {
            ctai_multi_seal(
                suite,
                &pol,
                dup_recips.as_ptr(),
                dup_recips.len(),
                CTAI_RECIPIENT_ANONYMOUS,
                ptr::null(),
                0,
                msg.as_ptr(),
                msg.len(),
                aad.as_ptr(),
                aad.len(),
                &mut dup_env.0,
            )
        },
        CTAI_ERR_MALFORMED_HEADER
    );

    // CNSA 2.0 forbids MultiRecip even under opt-in policy
    let cnsa_pol = policy(CTAI_POLICY_CNSA2_STRICT_OPT_IN, 1, 0);
    let mut cnsa_sk = [0u8; CTAI_SEED_BYTES];
    let mut cnsa_ek = OwnedBuf::new();
    assert_eq!(
        unsafe {
            ctai_kem_keygen(
                CTAI_SUITE_CNSA2_STRICT,
                1,
                cnsa_sk.as_mut_ptr(),
                &mut cnsa_ek.0,
            )
        },
        CTAI_OK
    );
    let cnsa_recips = [cnsa_ek.as_byte_slice()];
    let mut cnsa_env = OwnedBuf::new();
    assert_eq!(
        unsafe {
            ctai_multi_seal(
                CTAI_SUITE_CNSA2_STRICT,
                &cnsa_pol,
                cnsa_recips.as_ptr(),
                1,
                CTAI_RECIPIENT_ROUTING_HINT,
                ptr::null(),
                0,
                msg.as_ptr(),
                msg.len(),
                aad.as_ptr(),
                aad.len(),
                &mut cnsa_env.0,
            )
        },
        CTAI_ERR_POLICY_VIOLATION
    );
}

#[test]
fn signed_attached_and_detached_roundtrip_and_tamper() {
    let suite = CTAI_SUITE_INTEROP_XWING;
    let pol = policy(CTAI_POLICY_INTEROP_XWING, 1, 0);

    let mut sk = [0u8; CTAI_SEED_BYTES];
    let mut vk = OwnedBuf::new();
    assert_eq!(
        unsafe { ctai_sig_keygen(suite, 7, sk.as_mut_ptr(), &mut vk.0) },
        CTAI_OK
    );

    let msg = b"signed artifact payload";
    let aad = b"release:v0.2";

    // Attached signature
    let mut attached = OwnedBuf::new();
    assert_eq!(
        unsafe {
            ctai_sign(
                suite,
                &pol,
                sk.as_ptr(),
                7,
                msg.as_ptr(),
                msg.len(),
                aad.as_ptr(),
                aad.len(),
                0,
                &mut attached.0,
            )
        },
        CTAI_OK
    );
    let mut info = CtaiHeaderInfo::zeroed();
    assert_eq!(
        unsafe { ctai_inspect_header(attached.0.ptr, attached.0.len, &mut info) },
        CTAI_OK
    );
    assert_eq!(info.envelope_type, CTAI_ENV_SIGNED);
    assert_eq!(info.flags, 0);
    assert_eq!(info.key_epoch, 7);

    let mut verified_msg = OwnedBuf::new();
    assert_eq!(
        unsafe {
            ctai_verify(
                suite,
                &pol,
                vk.0.ptr,
                vk.0.len,
                attached.0.ptr,
                attached.0.len,
                ptr::null(),
                0,
                aad.as_ptr(),
                aad.len(),
                &mut verified_msg.0,
            )
        },
        CTAI_OK
    );
    assert_eq!(verified_msg.as_slice(), msg);

    // Attached verify with NULL out_message_opt succeeds too
    assert_eq!(
        unsafe {
            ctai_verify(
                suite,
                &pol,
                vk.0.ptr,
                vk.0.len,
                attached.0.ptr,
                attached.0.len,
                ptr::null(),
                0,
                aad.as_ptr(),
                aad.len(),
                ptr::null_mut(),
            )
        },
        CTAI_OK
    );

    // Detached signature
    let mut detached = OwnedBuf::new();
    assert_eq!(
        unsafe {
            ctai_sign(
                suite,
                &pol,
                sk.as_ptr(),
                7,
                msg.as_ptr(),
                msg.len(),
                aad.as_ptr(),
                aad.len(),
                1,
                &mut detached.0,
            )
        },
        CTAI_OK
    );
    assert_eq!(
        unsafe { ctai_inspect_header(detached.0.ptr, detached.0.len, &mut info) },
        CTAI_OK
    );
    assert_eq!(info.envelope_type, CTAI_ENV_SIGNED);
    assert_eq!(info.flags, CTAI_FLAG_DETACHED_SIG);

    let mut det_out = OwnedBuf::new();
    assert_eq!(
        unsafe {
            ctai_verify(
                suite,
                &pol,
                vk.0.ptr,
                vk.0.len,
                detached.0.ptr,
                detached.0.len,
                msg.as_ptr(),
                msg.len(),
                aad.as_ptr(),
                aad.len(),
                &mut det_out.0,
            )
        },
        CTAI_OK
    );
    assert!(det_out.0.ptr.is_null());

    // Tampered detached message fails AuthenticationFailed
    let bad_msg = b"tampered artifact payload";
    assert_eq!(
        unsafe {
            ctai_verify(
                suite,
                &pol,
                vk.0.ptr,
                vk.0.len,
                detached.0.ptr,
                detached.0.len,
                bad_msg.as_ptr(),
                bad_msg.len(),
                aad.as_ptr(),
                aad.len(),
                ptr::null_mut(),
            )
        },
        CTAI_ERR_AUTHENTICATION_FAILED
    );

    // Missing detached message fails MalformedHeader
    assert_eq!(
        unsafe {
            ctai_verify(
                suite,
                &pol,
                vk.0.ptr,
                vk.0.len,
                detached.0.ptr,
                detached.0.len,
                ptr::null(),
                0,
                aad.as_ptr(),
                aad.len(),
                ptr::null_mut(),
            )
        },
        CTAI_ERR_MALFORMED_HEADER
    );

    // Detached signature over empty message verified via non-null pointer with len == 0
    let mut empty_detached = OwnedBuf::new();
    assert_eq!(
        unsafe {
            ctai_sign(
                suite,
                &pol,
                sk.as_ptr(),
                7,
                ptr::null(),
                0,
                ptr::null(),
                0,
                1,
                &mut empty_detached.0,
            )
        },
        CTAI_OK
    );
    let empty_non_null: [u8; 1] = [0];
    assert_eq!(
        unsafe {
            ctai_verify(
                suite,
                &pol,
                vk.0.ptr,
                vk.0.len,
                empty_detached.0.ptr,
                empty_detached.0.len,
                empty_non_null.as_ptr(),
                0,
                ptr::null(),
                0,
                ptr::null_mut(),
            )
        },
        CTAI_OK
    );
}

#[test]
fn streaming_chunks_premature_finish_reordering_and_post_final() {
    for (suite, preset) in [
        (CTAI_SUITE_DEFAULT, CTAI_POLICY_SOVEREIGN_MAX),
        (CTAI_SUITE_CNSA2_STRICT, CTAI_POLICY_CNSA2_STRICT_OPT_IN),
    ] {
        let pol = policy(preset, 1, 0);
        let mut sk = [0u8; CTAI_SEED_BYTES];
        let mut ek = OwnedBuf::new();
        assert_eq!(
            unsafe { ctai_kem_keygen(suite, 3, sk.as_mut_ptr(), &mut ek.0) },
            CTAI_OK
        );
        let aad = b"stream:ffi-test";

        let mut sealer: *mut CtaiStreamSealer = ptr::null_mut();
        assert_eq!(
            unsafe {
                ctai_stream_sealer_new(
                    suite,
                    &pol,
                    ek.0.ptr,
                    ek.0.len,
                    aad.as_ptr(),
                    aad.len(),
                    &mut sealer,
                )
            },
            CTAI_OK
        );
        assert!(!sealer.is_null());

        let mut c0 = OwnedBuf::new();
        let mut c1 = OwnedBuf::new();
        let mut c2 = OwnedBuf::new();
        assert_eq!(
            unsafe { ctai_stream_sealer_seal_chunk(sealer, b"part1-".as_ptr(), 6, 0, &mut c0.0) },
            CTAI_OK
        );
        assert_eq!(
            unsafe { ctai_stream_sealer_seal_chunk(sealer, b"part2-".as_ptr(), 6, 0, &mut c1.0) },
            CTAI_OK
        );
        assert_eq!(
            unsafe { ctai_stream_sealer_seal_chunk(sealer, b"part3!".as_ptr(), 6, 1, &mut c2.0) },
            CTAI_OK
        );

        let mut info = CtaiHeaderInfo::zeroed();
        assert_eq!(
            unsafe { ctai_inspect_header(c0.0.ptr, c0.0.len, &mut info) },
            CTAI_OK
        );
        assert_eq!(info.envelope_type, CTAI_ENV_STREAM_CHUNK);
        assert_eq!(info.flags, 0);

        // Post-final seal fails
        let mut extra = OwnedBuf::new();
        assert_eq!(
            unsafe { ctai_stream_sealer_seal_chunk(sealer, b"extra".as_ptr(), 5, 1, &mut extra.0) },
            CTAI_ERR_STREAM_STATE_VIOLATION
        );
        unsafe { ctai_stream_sealer_free(sealer) };

        // Full ordered open + finish
        let mut opener: *mut CtaiStreamOpener = ptr::null_mut();
        assert_eq!(
            unsafe {
                ctai_stream_opener_new(
                    suite,
                    &pol,
                    sk.as_ptr(),
                    3,
                    aad.as_ptr(),
                    aad.len(),
                    &mut opener,
                )
            },
            CTAI_OK
        );
        let mut p0 = OwnedBuf::new();
        let mut p1 = OwnedBuf::new();
        let mut p2 = OwnedBuf::new();
        assert_eq!(
            unsafe { ctai_stream_opener_open_chunk(opener, c0.0.ptr, c0.0.len, &mut p0.0) },
            CTAI_OK
        );
        assert_eq!(
            unsafe { ctai_stream_opener_open_chunk(opener, c1.0.ptr, c1.0.len, &mut p1.0) },
            CTAI_OK
        );
        assert_eq!(
            unsafe { ctai_stream_opener_open_chunk(opener, c2.0.ptr, c2.0.len, &mut p2.0) },
            CTAI_OK
        );
        assert_eq!(p0.as_slice(), b"part1-");
        assert_eq!(p1.as_slice(), b"part2-");
        assert_eq!(p2.as_slice(), b"part3!");

        // Post-final open fails
        assert_eq!(
            unsafe { ctai_stream_opener_open_chunk(opener, c2.0.ptr, c2.0.len, &mut extra.0) },
            CTAI_ERR_STREAM_STATE_VIOLATION
        );
        assert_eq!(unsafe { ctai_stream_opener_finish(opener) }, CTAI_OK);
        // Second finish fails cleanly
        assert_eq!(
            unsafe { ctai_stream_opener_finish(opener) },
            CTAI_ERR_STREAM_STATE_VIOLATION
        );
        unsafe { ctai_stream_opener_free(opener) };

        // Premature finish fails with StreamStateViolation and still frees cleanly
        let mut trunc_opener: *mut CtaiStreamOpener = ptr::null_mut();
        assert_eq!(
            unsafe {
                ctai_stream_opener_new(
                    suite,
                    &pol,
                    sk.as_ptr(),
                    3,
                    aad.as_ptr(),
                    aad.len(),
                    &mut trunc_opener,
                )
            },
            CTAI_OK
        );
        let mut tp0 = OwnedBuf::new();
        assert_eq!(
            unsafe { ctai_stream_opener_open_chunk(trunc_opener, c0.0.ptr, c0.0.len, &mut tp0.0) },
            CTAI_OK
        );
        assert_eq!(
            unsafe { ctai_stream_opener_finish(trunc_opener) },
            CTAI_ERR_STREAM_STATE_VIOLATION
        );
        unsafe { ctai_stream_opener_free(trunc_opener) };

        // Reordered chunk fails with StreamStateViolation
        let mut reord_opener: *mut CtaiStreamOpener = ptr::null_mut();
        assert_eq!(
            unsafe {
                ctai_stream_opener_new(
                    suite,
                    &pol,
                    sk.as_ptr(),
                    3,
                    aad.as_ptr(),
                    aad.len(),
                    &mut reord_opener,
                )
            },
            CTAI_OK
        );
        assert_eq!(
            unsafe { ctai_stream_opener_open_chunk(reord_opener, c0.0.ptr, c0.0.len, &mut tp0.0) },
            CTAI_OK
        );
        assert_eq!(
            unsafe {
                ctai_stream_opener_open_chunk(reord_opener, c2.0.ptr, c2.0.len, &mut extra.0)
            },
            CTAI_ERR_STREAM_STATE_VIOLATION
        );
        unsafe { ctai_stream_opener_free(reord_opener) };

        // 0x04 StreamChunk has no sender signature support, so require_sender_signature == 1 must fail closed
        let sig_pol = policy(preset, 1, 1);
        let mut sig_sealer: *mut CtaiStreamSealer = ptr::NonNull::dangling().as_ptr();
        assert_eq!(
            unsafe {
                ctai_stream_sealer_new(
                    suite,
                    &sig_pol,
                    ek.0.ptr,
                    ek.0.len,
                    aad.as_ptr(),
                    aad.len(),
                    &mut sig_sealer,
                )
            },
            CTAI_ERR_POLICY_VIOLATION
        );
        assert!(sig_sealer.is_null());

        let mut sig_opener: *mut CtaiStreamOpener = ptr::NonNull::dangling().as_ptr();
        assert_eq!(
            unsafe {
                ctai_stream_opener_new(
                    suite,
                    &sig_pol,
                    sk.as_ptr(),
                    3,
                    aad.as_ptr(),
                    aad.len(),
                    &mut sig_opener,
                )
            },
            CTAI_ERR_POLICY_VIOLATION
        );
        assert!(sig_opener.is_null());
    }
}

#[test]
fn policy_matrix_epoch_and_null_invalid_arg_boundaries() {
    let sov = policy(CTAI_POLICY_SOVEREIGN_MAX, 1, 0);
    let non_lat = policy(CTAI_POLICY_SOVEREIGN_MAX_NON_LATTICE, 1, 0);
    let interop = policy(CTAI_POLICY_INTEROP_XWING, 1, 0);
    let bal = policy(CTAI_POLICY_SOVEREIGN_BALANCED_NON_MRAE, 1, 0);
    let cnsa = policy(CTAI_POLICY_CNSA2_STRICT_OPT_IN, 1, 0);

    // Generate X-Wing (0x0201) and Frodo (0x0102) and CNSA (0x0301) and Balanced (0x0103) keys
    let mut frodo_sk = [0u8; CTAI_SEED_BYTES];
    let mut frodo_ek = OwnedBuf::new();
    assert_eq!(
        unsafe {
            ctai_kem_keygen(
                CTAI_SUITE_SOVEREIGN_MAX_FRODO,
                4,
                frodo_sk.as_mut_ptr(),
                &mut frodo_ek.0,
            )
        },
        CTAI_OK
    );

    let mut xw_sk = [0u8; CTAI_SEED_BYTES];
    let mut xw_ek = OwnedBuf::new();
    assert_eq!(
        unsafe {
            ctai_kem_keygen(
                CTAI_SUITE_INTEROP_XWING,
                4,
                xw_sk.as_mut_ptr(),
                &mut xw_ek.0,
            )
        },
        CTAI_OK
    );

    let mut bal_sk = [0u8; CTAI_SEED_BYTES];
    let mut bal_ek = OwnedBuf::new();
    assert_eq!(
        unsafe {
            ctai_kem_keygen(
                CTAI_SUITE_SOVEREIGN_BALANCED,
                4,
                bal_sk.as_mut_ptr(),
                &mut bal_ek.0,
            )
        },
        CTAI_OK
    );

    let mut cnsa_sk = [0u8; CTAI_SEED_BYTES];
    let mut cnsa_ek = OwnedBuf::new();
    assert_eq!(
        unsafe {
            ctai_kem_keygen(
                CTAI_SUITE_CNSA2_STRICT,
                4,
                cnsa_sk.as_mut_ptr(),
                &mut cnsa_ek.0,
            )
        },
        CTAI_OK
    );

    let mut out = OwnedBuf::new();
    // Non-lattice policy rejects 0x0102
    assert_eq!(
        unsafe {
            ctai_seal(
                CTAI_SUITE_SOVEREIGN_MAX_FRODO,
                &non_lat,
                frodo_ek.0.ptr,
                frodo_ek.0.len,
                ptr::null(),
                0,
                b"hi".as_ptr(),
                2,
                ptr::null(),
                0,
                &mut out.0,
            )
        },
        CTAI_ERR_POLICY_VIOLATION
    );
    // Default sovereign policy rejects 0x0201, 0x0103, and 0x0301
    for (s, ek) in [
        (CTAI_SUITE_INTEROP_XWING, &xw_ek),
        (CTAI_SUITE_SOVEREIGN_BALANCED, &bal_ek),
        (CTAI_SUITE_CNSA2_STRICT, &cnsa_ek),
    ] {
        assert_eq!(
            unsafe {
                ctai_seal(
                    s,
                    &sov,
                    ek.0.ptr,
                    ek.0.len,
                    ptr::null(),
                    0,
                    b"hi".as_ptr(),
                    2,
                    ptr::null(),
                    0,
                    &mut out.0,
                )
            },
            CTAI_ERR_POLICY_VIOLATION
        );
    }
    // Interop policy rejects 0x0103 and 0x0301
    assert_eq!(
        unsafe {
            ctai_seal(
                CTAI_SUITE_SOVEREIGN_BALANCED,
                &interop,
                bal_ek.0.ptr,
                bal_ek.0.len,
                ptr::null(),
                0,
                b"hi".as_ptr(),
                2,
                ptr::null(),
                0,
                &mut out.0,
            )
        },
        CTAI_ERR_POLICY_VIOLATION
    );
    // Balanced non-MRAE policy rejects 0x0201 and 0x0301
    assert_eq!(
        unsafe {
            ctai_seal(
                CTAI_SUITE_INTEROP_XWING,
                &bal,
                xw_ek.0.ptr,
                xw_ek.0.len,
                ptr::null(),
                0,
                b"hi".as_ptr(),
                2,
                ptr::null(),
                0,
                &mut out.0,
            )
        },
        CTAI_ERR_POLICY_VIOLATION
    );
    assert_eq!(
        unsafe {
            ctai_seal(
                CTAI_SUITE_CNSA2_STRICT,
                &bal,
                cnsa_ek.0.ptr,
                cnsa_ek.0.len,
                ptr::null(),
                0,
                b"hi".as_ptr(),
                2,
                ptr::null(),
                0,
                &mut out.0,
            )
        },
        CTAI_ERR_POLICY_VIOLATION
    );
    // CNSA2 opt-in permits 0x0301 seal, then default policy rejects opening it
    assert_eq!(
        unsafe {
            ctai_seal(
                CTAI_SUITE_CNSA2_STRICT,
                &cnsa,
                cnsa_ek.0.ptr,
                cnsa_ek.0.len,
                ptr::null(),
                0,
                b"cnsa".as_ptr(),
                4,
                ptr::null(),
                0,
                &mut out.0,
            )
        },
        CTAI_OK
    );
    let mut cnsa_pt = OwnedBuf::new();
    assert_eq!(
        unsafe {
            ctai_open(
                CTAI_SUITE_CNSA2_STRICT,
                &sov,
                cnsa_sk.as_ptr(),
                4,
                ptr::null(),
                0,
                out.0.ptr,
                out.0.len,
                ptr::null(),
                0,
                &mut cnsa_pt.0,
            )
        },
        CTAI_ERR_POLICY_VIOLATION
    );

    // Expired epoch rejected
    let expired_pol = policy(CTAI_POLICY_CNSA2_STRICT_OPT_IN, 5, 0);
    assert_eq!(
        unsafe {
            ctai_open(
                CTAI_SUITE_CNSA2_STRICT,
                &expired_pol,
                cnsa_sk.as_ptr(),
                4,
                ptr::null(),
                0,
                out.0.ptr,
                out.0.len,
                ptr::null(),
                0,
                &mut cnsa_pt.0,
            )
        },
        CTAI_ERR_KEY_EPOCH_EXPIRED
    );

    // Null & invalid argument checks + out_* zeroization
    let mut dirty_sk = [0xAAu8; CTAI_SEED_BYTES];
    let mut dirty_buf = CtaiBuffer {
        ptr: ptr::NonNull::<u8>::dangling().as_ptr(),
        len: 42,
        cap: 99,
    };
    assert_eq!(
        unsafe { ctai_kem_keygen(0x9999, 1, dirty_sk.as_mut_ptr(), &mut dirty_buf) },
        CTAI_ERR_INVALID_ARGUMENT
    );
    assert_eq!(dirty_sk, [0u8; CTAI_SEED_BYTES]);
    assert!(dirty_buf.ptr.is_null());
    assert_eq!(dirty_buf.len, 0);
    assert_eq!(dirty_buf.cap, 0);

    assert_eq!(
        unsafe { ctai_kem_keygen(CTAI_SUITE_INTEROP_XWING, 1, ptr::null_mut(), &mut dirty_buf) },
        CTAI_ERR_NULL_POINTER
    );
    assert_eq!(
        unsafe {
            ctai_kem_keygen(
                CTAI_SUITE_INTEROP_XWING,
                1,
                dirty_sk.as_mut_ptr(),
                ptr::null_mut(),
            )
        },
        CTAI_ERR_NULL_POINTER
    );

    let bad_preset = policy(99, 1, 0);
    assert_eq!(
        unsafe {
            ctai_seal(
                CTAI_SUITE_INTEROP_XWING,
                &bad_preset,
                xw_ek.0.ptr,
                xw_ek.0.len,
                ptr::null(),
                0,
                b"hi".as_ptr(),
                2,
                ptr::null(),
                0,
                &mut out.0,
            )
        },
        CTAI_ERR_INVALID_ARGUMENT
    );
    assert_eq!(
        unsafe {
            ctai_seal(
                CTAI_SUITE_INTEROP_XWING,
                ptr::null(),
                xw_ek.0.ptr,
                xw_ek.0.len,
                ptr::null(),
                0,
                b"hi".as_ptr(),
                2,
                ptr::null(),
                0,
                &mut out.0,
            )
        },
        CTAI_ERR_NULL_POINTER
    );
    // (NULL, >0) rejected with CTAI_ERR_NULL_POINTER
    assert_eq!(
        unsafe {
            ctai_seal(
                CTAI_SUITE_INTEROP_XWING,
                &interop,
                xw_ek.0.ptr,
                xw_ek.0.len,
                ptr::null(),
                0,
                ptr::null(),
                5,
                ptr::null(),
                0,
                &mut out.0,
            )
        },
        CTAI_ERR_NULL_POINTER
    );
    // Invalid recipient_mode and multi-seal bounds
    let recips = [xw_ek.as_byte_slice()];
    assert_eq!(
        unsafe {
            ctai_multi_seal(
                CTAI_SUITE_INTEROP_XWING,
                &interop,
                recips.as_ptr(),
                1,
                9,
                ptr::null(),
                0,
                b"hi".as_ptr(),
                2,
                ptr::null(),
                0,
                &mut out.0,
            )
        },
        CTAI_ERR_INVALID_ARGUMENT
    );
    assert_eq!(
        unsafe {
            ctai_multi_seal(
                CTAI_SUITE_INTEROP_XWING,
                &interop,
                ptr::null(),
                1,
                CTAI_RECIPIENT_ANONYMOUS,
                ptr::null(),
                0,
                b"hi".as_ptr(),
                2,
                ptr::null(),
                0,
                &mut out.0,
            )
        },
        CTAI_ERR_NULL_POINTER
    );
    assert_eq!(
        unsafe {
            ctai_multi_seal(
                CTAI_SUITE_INTEROP_XWING,
                &interop,
                recips.as_ptr(),
                65,
                CTAI_RECIPIENT_ANONYMOUS,
                ptr::null(),
                0,
                b"hi".as_ptr(),
                2,
                ptr::null(),
                0,
                &mut out.0,
            )
        },
        CTAI_ERR_MALFORMED_HEADER
    );

    // Corrupted header inspection initializes out_info to zero and fails cleanly
    let mut info = CtaiHeaderInfo {
        suite_id: 1,
        envelope_type: 2,
        _pad0: 3,
        flags: 4,
        _pad1: 5,
        key_epoch: 6,
    };
    assert_eq!(
        unsafe { ctai_inspect_header(b"BAD!".as_ptr(), 4, &mut info) },
        CTAI_ERR_MALFORMED_HEADER
    );
    assert_eq!(info, CtaiHeaderInfo::zeroed());

    // Unsupported version in header
    let bad_ver = [
        b'C', b'T', b'P', b'Q', 0x02, 0x01, 0x01, 0x01, 0, 0, 0, 1, 0, 0, 0, 0,
    ];
    assert_eq!(
        unsafe { ctai_inspect_header(bad_ver.as_ptr(), bad_ver.len(), &mut info) },
        CTAI_ERR_MALFORMED_HEADER
    );

    // Short EK fails InvalidKeyLength
    let mut short_ek = OwnedBuf::new();
    let mut short_out = OwnedBuf::new();
    assert_eq!(
        unsafe {
            ctai_kem_keygen(
                CTAI_SUITE_INTEROP_XWING,
                1,
                xw_sk.as_mut_ptr(),
                &mut short_ek.0,
            )
        },
        CTAI_OK
    );
    let trimmed_len = short_ek.0.len.saturating_sub(1);
    assert_eq!(
        unsafe {
            ctai_seal(
                CTAI_SUITE_INTEROP_XWING,
                &interop,
                short_ek.0.ptr,
                trimmed_len,
                ptr::null(),
                0,
                b"hi".as_ptr(),
                2,
                ptr::null(),
                0,
                &mut short_out.0,
            )
        },
        CTAI_ERR_MALFORMED_HEADER
    );
    // Flip a byte in a buffer via as_mut_slice to verify tamper detection
    let mut valid_env = OwnedBuf::new();
    assert_eq!(
        unsafe {
            ctai_seal(
                CTAI_SUITE_INTEROP_XWING,
                &interop,
                xw_ek.0.ptr,
                xw_ek.0.len,
                ptr::null(),
                0,
                b"tamper".as_ptr(),
                6,
                ptr::null(),
                0,
                &mut valid_env.0,
            )
        },
        CTAI_OK
    );
    if let Some(last) = valid_env.as_mut_slice().last_mut() {
        *last ^= 0xFF;
    }
    let mut tampered_pt = OwnedBuf::new();
    assert_eq!(
        unsafe {
            ctai_open(
                CTAI_SUITE_INTEROP_XWING,
                &interop,
                xw_sk.as_ptr(),
                4,
                ptr::null(),
                0,
                valid_env.0.ptr,
                valid_env.0.len,
                ptr::null(),
                0,
                &mut tampered_pt.0,
            )
        },
        CTAI_ERR_AUTHENTICATION_FAILED
    );

    // (NULL, 0) on required key pointers returns CTAI_ERR_NULL_POINTER,
    // while (non-null, 0) fails with CTAI_ERR_MALFORMED_HEADER.
    let non_null_empty: [u8; 1] = [0];
    assert_eq!(
        unsafe {
            ctai_seal(
                CTAI_SUITE_INTEROP_XWING,
                &interop,
                ptr::null(),
                0,
                ptr::null(),
                0,
                b"hi".as_ptr(),
                2,
                ptr::null(),
                0,
                &mut short_out.0,
            )
        },
        CTAI_ERR_NULL_POINTER
    );
    assert_eq!(
        unsafe {
            ctai_seal(
                CTAI_SUITE_INTEROP_XWING,
                &interop,
                non_null_empty.as_ptr(),
                0,
                ptr::null(),
                0,
                b"hi".as_ptr(),
                2,
                ptr::null(),
                0,
                &mut short_out.0,
            )
        },
        CTAI_ERR_MALFORMED_HEADER
    );
    assert_eq!(
        unsafe {
            ctai_multi_seal(
                CTAI_SUITE_INTEROP_XWING,
                &interop,
                ptr::null(),
                0,
                CTAI_RECIPIENT_ANONYMOUS,
                ptr::null(),
                0,
                b"hi".as_ptr(),
                2,
                ptr::null(),
                0,
                &mut short_out.0,
            )
        },
        CTAI_ERR_NULL_POINTER
    );
    let null_elem_recips = [CtaiByteSlice {
        ptr: ptr::null(),
        len: 0,
    }];
    assert_eq!(
        unsafe {
            ctai_multi_seal(
                CTAI_SUITE_INTEROP_XWING,
                &interop,
                null_elem_recips.as_ptr(),
                1,
                CTAI_RECIPIENT_ANONYMOUS,
                ptr::null(),
                0,
                b"hi".as_ptr(),
                2,
                ptr::null(),
                0,
                &mut short_out.0,
            )
        },
        CTAI_ERR_NULL_POINTER
    );
    let mut dummy_sig_env = OwnedBuf::new();
    let mut sig_sk = [0u8; CTAI_SEED_BYTES];
    let mut sig_vk = OwnedBuf::new();
    assert_eq!(
        unsafe {
            ctai_sig_keygen(
                CTAI_SUITE_INTEROP_XWING,
                1,
                sig_sk.as_mut_ptr(),
                &mut sig_vk.0,
            )
        },
        CTAI_OK
    );
    assert_eq!(
        unsafe {
            ctai_sign(
                CTAI_SUITE_INTEROP_XWING,
                &interop,
                sig_sk.as_ptr(),
                1,
                ptr::null(),
                0,
                ptr::null(),
                0,
                0,
                &mut dummy_sig_env.0,
            )
        },
        CTAI_OK
    );
    assert_eq!(
        unsafe {
            ctai_verify(
                CTAI_SUITE_INTEROP_XWING,
                &interop,
                ptr::null(),
                0,
                dummy_sig_env.0.ptr,
                dummy_sig_env.0.len,
                ptr::null(),
                0,
                ptr::null(),
                0,
                ptr::null_mut(),
            )
        },
        CTAI_ERR_NULL_POINTER
    );
    assert_eq!(
        unsafe {
            ctai_verify(
                CTAI_SUITE_INTEROP_XWING,
                &interop,
                non_null_empty.as_ptr(),
                0,
                dummy_sig_env.0.ptr,
                dummy_sig_env.0.len,
                ptr::null(),
                0,
                ptr::null(),
                0,
                ptr::null_mut(),
            )
        },
        CTAI_ERR_MALFORMED_HEADER
    );
    let mut null_sealer: *mut CtaiStreamSealer = ptr::NonNull::dangling().as_ptr();
    assert_eq!(
        unsafe {
            ctai_stream_sealer_new(
                CTAI_SUITE_INTEROP_XWING,
                &interop,
                ptr::null(),
                0,
                ptr::null(),
                0,
                &mut null_sealer,
            )
        },
        CTAI_ERR_NULL_POINTER
    );
    assert!(null_sealer.is_null());
    assert_eq!(
        unsafe {
            ctai_open(
                CTAI_SUITE_INTEROP_XWING,
                &interop,
                ptr::null(),
                1,
                ptr::null(),
                0,
                valid_env.0.ptr,
                valid_env.0.len,
                ptr::null(),
                0,
                &mut tampered_pt.0,
            )
        },
        CTAI_ERR_NULL_POINTER
    );
    assert_eq!(
        unsafe {
            ctai_multi_open(
                CTAI_SUITE_INTEROP_XWING,
                &interop,
                ptr::null(),
                1,
                ptr::null(),
                0,
                valid_env.0.ptr,
                valid_env.0.len,
                ptr::null(),
                0,
                &mut tampered_pt.0,
            )
        },
        CTAI_ERR_NULL_POINTER
    );
    assert_eq!(
        unsafe {
            ctai_sign(
                CTAI_SUITE_INTEROP_XWING,
                &interop,
                ptr::null(),
                1,
                ptr::null(),
                0,
                ptr::null(),
                0,
                0,
                &mut short_out.0,
            )
        },
        CTAI_ERR_NULL_POINTER
    );
    let mut null_opener: *mut CtaiStreamOpener = ptr::NonNull::dangling().as_ptr();
    assert_eq!(
        unsafe {
            ctai_stream_opener_new(
                CTAI_SUITE_INTEROP_XWING,
                &interop,
                ptr::null(),
                1,
                ptr::null(),
                0,
                &mut null_opener,
            )
        },
        CTAI_ERR_NULL_POINTER
    );
    assert!(null_opener.is_null());

    // Null stream handles fail cleanly
    assert_eq!(
        unsafe {
            ctai_stream_sealer_seal_chunk(ptr::null_mut(), b"a".as_ptr(), 1, 1, &mut short_out.0)
        },
        CTAI_ERR_NULL_POINTER
    );
    assert_eq!(
        unsafe {
            ctai_stream_opener_open_chunk(ptr::null_mut(), b"a".as_ptr(), 1, &mut short_out.0)
        },
        CTAI_ERR_NULL_POINTER
    );
    assert_eq!(
        unsafe { ctai_stream_opener_finish(ptr::null_mut()) },
        CTAI_ERR_NULL_POINTER
    );
    unsafe {
        ctai_stream_sealer_free(ptr::null_mut());
        ctai_stream_opener_free(ptr::null_mut());
    }
}

#[test]
fn cached_keys_caller_buffer_streaming_and_batch_ffi() {
    for (suite, preset, cache_mat_a) in [
        (
            CTAI_SUITE_SOVEREIGN_MAX_FRODO,
            CTAI_POLICY_SOVEREIGN_MAX,
            true,
        ),
        (CTAI_SUITE_INTEROP_XWING, CTAI_POLICY_INTEROP_XWING, false),
    ] {
        let pol_signed = policy(preset, 1, 1);
        let pol_open = policy(preset, 1, 0);

        let mut kem_sk = [0u8; CTAI_SEED_BYTES];
        let mut kem_ek = OwnedBuf::new();
        assert_eq!(
            unsafe { ctai_kem_keygen(suite, 2, kem_sk.as_mut_ptr(), &mut kem_ek.0) },
            CTAI_OK
        );

        let mut sig_sk = [0u8; CTAI_SEED_BYTES];
        let mut sig_vk = OwnedBuf::new();
        assert_eq!(
            unsafe { ctai_sig_keygen(suite, 2, sig_sk.as_mut_ptr(), &mut sig_vk.0) },
            CTAI_OK
        );

        // Expand KEM key (with optional Matrix A cache for 0x0102) & prepare Sig key
        let mut exp_kem: *mut CtaiExpandedKemKey = ptr::null_mut();
        let rc = if cache_mat_a {
            unsafe { ctai_kem_key_expand_cached_matrix_a(suite, kem_sk.as_ptr(), 2, &mut exp_kem) }
        } else {
            unsafe { ctai_kem_key_expand(suite, kem_sk.as_ptr(), 2, &mut exp_kem) }
        };
        assert_eq!(rc, CTAI_OK);
        assert!(!exp_kem.is_null());

        let mut prep_sig: *mut CtaiPreparedSigKey = ptr::null_mut();
        assert_eq!(
            unsafe { ctai_sig_key_prepare(suite, sig_sk.as_ptr(), 2, &mut prep_sig) },
            CTAI_OK
        );
        assert!(!prep_sig.is_null());

        // 1. Seal prepared + Open expanded (0x01)
        let aad = b"ffi:phase2-aad";
        let pt = b"cached-key high-frequency payload";
        let mut env = OwnedBuf::new();
        assert_eq!(
            unsafe {
                ctai_seal_prepared(
                    prep_sig,
                    &pol_signed,
                    kem_ek.0.ptr,
                    kem_ek.0.len,
                    pt.as_ptr(),
                    pt.len(),
                    aad.as_ptr(),
                    aad.len(),
                    &mut env.0,
                )
            },
            CTAI_OK
        );
        let mut dec = OwnedBuf::new();
        assert_eq!(
            unsafe {
                ctai_open_expanded(
                    exp_kem,
                    &pol_signed,
                    sig_vk.0.ptr,
                    sig_vk.0.len,
                    env.0.ptr,
                    env.0.len,
                    aad.as_ptr(),
                    aad.len(),
                    &mut dec.0,
                )
            },
            CTAI_OK
        );
        assert_eq!(dec.as_slice(), pt);

        // 2. Multi-recipient seal prepared + open expanded (0x02)
        let ek_slices = [CtaiByteSlice {
            ptr: kem_ek.0.ptr,
            len: kem_ek.0.len,
        }];
        let mut multi_env = OwnedBuf::new();
        assert_eq!(
            unsafe {
                ctai_multi_seal_prepared(
                    prep_sig,
                    &pol_signed,
                    ek_slices.as_ptr(),
                    1,
                    CTAI_RECIPIENT_ROUTING_HINT,
                    pt.as_ptr(),
                    pt.len(),
                    aad.as_ptr(),
                    aad.len(),
                    &mut multi_env.0,
                )
            },
            CTAI_OK
        );
        let mut multi_dec = OwnedBuf::new();
        assert_eq!(
            unsafe {
                ctai_multi_open_expanded(
                    exp_kem,
                    &pol_signed,
                    sig_vk.0.ptr,
                    sig_vk.0.len,
                    multi_env.0.ptr,
                    multi_env.0.len,
                    aad.as_ptr(),
                    aad.len(),
                    &mut multi_dec.0,
                )
            },
            CTAI_OK
        );
        assert_eq!(multi_dec.as_slice(), pt);

        // 3. Batch open (3 envelopes: 2 valid + 1 tampered)
        let mut env2 = OwnedBuf::new();
        assert_eq!(
            unsafe {
                ctai_seal(
                    suite,
                    &pol_open,
                    kem_ek.0.ptr,
                    kem_ek.0.len,
                    ptr::null(),
                    0,
                    b"batch-msg-1".as_ptr(),
                    11,
                    aad.as_ptr(),
                    aad.len(),
                    &mut env2.0,
                )
            },
            CTAI_OK
        );
        let mut env3 = OwnedBuf::new();
        assert_eq!(
            unsafe {
                ctai_seal(
                    suite,
                    &pol_open,
                    kem_ek.0.ptr,
                    kem_ek.0.len,
                    ptr::null(),
                    0,
                    b"batch-msg-2".as_ptr(),
                    11,
                    aad.as_ptr(),
                    aad.len(),
                    &mut env3.0,
                )
            },
            CTAI_OK
        );
        let mut bad_env = env3.as_slice().to_vec();
        if let Some(last) = bad_env.last_mut() {
            *last ^= 0xFF;
        }
        let env_batch = [
            CtaiByteSlice {
                ptr: env2.0.ptr,
                len: env2.0.len,
            },
            CtaiByteSlice {
                ptr: bad_env.as_ptr(),
                len: bad_env.len(),
            },
            CtaiByteSlice {
                ptr: env3.0.ptr,
                len: env3.0.len,
            },
        ];
        let aad_batch = [
            CtaiByteSlice {
                ptr: aad.as_ptr(),
                len: aad.len(),
            },
            CtaiByteSlice {
                ptr: aad.as_ptr(),
                len: aad.len(),
            },
            CtaiByteSlice {
                ptr: aad.as_ptr(),
                len: aad.len(),
            },
        ];
        let mut out_pts = [
            CtaiBuffer::empty(),
            CtaiBuffer::empty(),
            CtaiBuffer::empty(),
        ];
        let mut out_sts = [-99i32; 3];
        assert_eq!(
            unsafe {
                ctai_open_batch_expanded(
                    exp_kem,
                    &pol_open,
                    ptr::null(),
                    0,
                    env_batch.as_ptr(),
                    aad_batch.as_ptr(),
                    3,
                    out_pts.as_mut_ptr(),
                    out_sts.as_mut_ptr(),
                )
            },
            CTAI_OK
        );
        assert_eq!(out_sts[0], CTAI_OK);
        assert_eq!(out_sts[1], CTAI_ERR_AUTHENTICATION_FAILED);
        assert_eq!(out_sts[2], CTAI_OK);
        let [b0, b1, b2] = out_pts;
        let p0 = OwnedBuf(b0);
        let p1 = OwnedBuf(b1);
        let p2 = OwnedBuf(b2);
        assert_eq!(p0.as_slice(), b"batch-msg-1");
        assert!(p1.0.ptr.is_null());
        assert_eq!(p2.as_slice(), b"batch-msg-2");

        // 4. Sign prepared + Batch verify (2 valid + 1 tampered)
        let mut s1 = OwnedBuf::new();
        let mut s2 = OwnedBuf::new();
        assert_eq!(
            unsafe {
                ctai_sign_prepared(
                    prep_sig,
                    &pol_open,
                    b"signed-1".as_ptr(),
                    8,
                    aad.as_ptr(),
                    aad.len(),
                    0,
                    &mut s1.0,
                )
            },
            CTAI_OK
        );
        assert_eq!(
            unsafe {
                ctai_sign_prepared(
                    prep_sig,
                    &pol_open,
                    b"signed-2".as_ptr(),
                    8,
                    aad.as_ptr(),
                    aad.len(),
                    0,
                    &mut s2.0,
                )
            },
            CTAI_OK
        );
        let mut s_bad = s2.as_slice().to_vec();
        if let Some(last) = s_bad.last_mut() {
            *last ^= 0x55;
        }
        let sig_batch = [
            CtaiByteSlice {
                ptr: s1.0.ptr,
                len: s1.0.len,
            },
            CtaiByteSlice {
                ptr: s_bad.as_ptr(),
                len: s_bad.len(),
            },
            CtaiByteSlice {
                ptr: s2.0.ptr,
                len: s2.0.len,
            },
        ];
        let mut ver_sts = [-99i32; 3];
        assert_eq!(
            unsafe {
                ctai_verify_batch(
                    suite,
                    &pol_open,
                    sig_vk.0.ptr,
                    sig_vk.0.len,
                    sig_batch.as_ptr(),
                    ptr::null(),
                    aad_batch.as_ptr(),
                    3,
                    ver_sts.as_mut_ptr(),
                )
            },
            CTAI_OK
        );
        assert_eq!(ver_sts, [CTAI_OK, CTAI_ERR_AUTHENTICATION_FAILED, CTAI_OK]);

        // 5. Zero-alloc caller-buffer streaming (`_into`) + expanded stream opener + lifetime independence
        let mut sealer: *mut CtaiStreamSealer = ptr::null_mut();
        assert_eq!(
            unsafe {
                ctai_stream_sealer_new(
                    suite,
                    &pol_open,
                    kem_ek.0.ptr,
                    kem_ek.0.len,
                    aad.as_ptr(),
                    aad.len(),
                    &mut sealer,
                )
            },
            CTAI_OK
        );
        let mut opener: *mut CtaiStreamOpener = ptr::null_mut();
        assert_eq!(
            unsafe {
                ctai_stream_opener_new_expanded(
                    exp_kem,
                    &pol_open,
                    aad.as_ptr(),
                    aad.len(),
                    &mut opener,
                )
            },
            CTAI_OK
        );

        // Free expanded key BEFORE opening chunk 0 — Arc ref keeps stream opener 100% valid!
        unsafe {
            ctai_kem_key_free(exp_kem);
            ctai_sig_key_free(prep_sig);
        }

        // Query exact size with (NULL, 0) -> CTAI_ERR_BUFFER_TOO_SMALL + required len, state intact
        let mut needed = 0usize;
        assert_eq!(
            unsafe {
                ctai_stream_sealer_seal_chunk_into(
                    sealer,
                    b"chunk-zero".as_ptr(),
                    10,
                    0,
                    ptr::null_mut(),
                    0,
                    &mut needed,
                )
            },
            CTAI_ERR_BUFFER_TOO_SMALL
        );
        assert!(needed > 10);

        let mut c0_buf = vec![0u8; needed];
        let mut c0_len = 0usize;
        assert_eq!(
            unsafe {
                ctai_stream_sealer_seal_chunk_into(
                    sealer,
                    b"chunk-zero".as_ptr(),
                    10,
                    0,
                    c0_buf.as_mut_ptr(),
                    c0_buf.len(),
                    &mut c0_len,
                )
            },
            CTAI_OK
        );
        assert_eq!(c0_len, needed);

        let mut c1_buf = vec![0u8; 512];
        let mut c1_len = 0usize;
        assert_eq!(
            unsafe {
                ctai_stream_sealer_seal_chunk_into(
                    sealer,
                    b"chunk-final".as_ptr(),
                    11,
                    1,
                    c1_buf.as_mut_ptr(),
                    c1_buf.len(),
                    &mut c1_len,
                )
            },
            CTAI_OK
        );

        // Undersized open buffer returns CTAI_ERR_BUFFER_TOO_SMALL without advancing opener seq
        let mut tiny = [0u8; 4];
        let mut pt_needed = 0usize;
        assert_eq!(
            unsafe {
                ctai_stream_opener_open_chunk_into(
                    opener,
                    c0_buf.as_ptr(),
                    c0_len,
                    tiny.as_mut_ptr(),
                    tiny.len(),
                    &mut pt_needed,
                )
            },
            CTAI_ERR_BUFFER_TOO_SMALL
        );
        assert_eq!(pt_needed, 10);

        let mut pt0 = [0u8; 16];
        let mut pt0_len = 0usize;
        assert_eq!(
            unsafe {
                ctai_stream_opener_open_chunk_into(
                    opener,
                    c0_buf.as_ptr(),
                    c0_len,
                    pt0.as_mut_ptr(),
                    pt0.len(),
                    &mut pt0_len,
                )
            },
            CTAI_OK
        );
        assert_eq!(pt0.get(..pt0_len), Some(b"chunk-zero".as_slice()));

        let mut pt1 = [0u8; 16];
        let mut pt1_len = 0usize;
        assert_eq!(
            unsafe {
                ctai_stream_opener_open_chunk_into(
                    opener,
                    c1_buf.as_ptr(),
                    c1_len,
                    pt1.as_mut_ptr(),
                    pt1.len(),
                    &mut pt1_len,
                )
            },
            CTAI_OK
        );
        assert_eq!(pt1.get(..pt1_len), Some(b"chunk-final".as_slice()));
        assert_eq!(unsafe { ctai_stream_opener_finish(opener) }, CTAI_OK);

        unsafe {
            ctai_stream_sealer_free(sealer);
            ctai_stream_opener_free(opener);
            ctai_kem_key_free(ptr::null_mut());
            ctai_sig_key_free(ptr::null_mut());
        }
    }
}
