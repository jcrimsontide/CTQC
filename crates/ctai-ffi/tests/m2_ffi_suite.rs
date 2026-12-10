//! Integration, ABI layout, and misuse-resistance tests for the M2 C99 FFI exports.

#![allow(unsafe_code)]

use core::mem::{align_of, offset_of, size_of};
use core::ptr;

use ctai_envelope::{ExpectedContext, RequiredContextSchema};

use ctai_ffi::{
    CTAI_CTX_SCHEMA_CUSTOM, CTAI_CTX_SCHEMA_STANDARD_OBJECT_V1, CTAI_CTX_SCHEMA_STANDARD_RPC_V1,
    CTAI_DEFAULT_ATOMIC_STREAM_MAX_BYTES, CTAI_ENV_SEEKABLE_ARCHIVE, CTAI_ENV_SINGLE_RECIP,
    CTAI_ERR_AUTHENTICATION_FAILED, CTAI_ERR_INVALID_ARGUMENT, CTAI_ERR_MALFORMED_HEADER,
    CTAI_ERR_NULL_POINTER, CTAI_ERR_POLICY_VIOLATION, CTAI_ERR_STREAM_STATE_VIOLATION,
    CTAI_FLAG_ATTACHED_SIG, CTAI_OK, CTAI_POLICY_INTEROP_XWING, CTAI_POLICY_PRODUCTION_V1_COMPACT,
    CTAI_POLICY_PRODUCTION_V1_SOVEREIGN, CTAI_SEED_BYTES, CTAI_SUITE_INTEROP_XWING,
    CTAI_SUITE_SOVEREIGN_MAX_FRODO, CtaiAtomicStreamOpener, CtaiBuffer, CtaiContextEntry,
    CtaiExpandedKemKey, CtaiHeaderInfo, CtaiPolicy, CtaiPreparedSigKey, CtaiSessionChannel,
    CtaiSessionPending, CtaiSessionPendingRekey, CtaiStreamOpener, CtaiStreamSealer,
    ctai_atomic_stream_finish_and_commit, ctai_atomic_stream_opener_free,
    ctai_atomic_stream_opener_new_expanded, ctai_atomic_stream_push_chunk, ctai_buffer_free,
    ctai_context_encode_canonical, ctai_inspect_header, ctai_kem_key_expand, ctai_kem_key_free,
    ctai_kem_keygen, ctai_open_authenticated_object_expanded,
    ctai_open_authenticated_object_expanded_with_receipt, ctai_seal,
    ctai_seal_authenticated_object_prepared, ctai_session_accept_expanded,
    ctai_session_channel_free, ctai_session_finish_initiator, ctai_session_initiate,
    ctai_session_initiate_pq_rekey, ctai_session_open_frame_into, ctai_session_pending_free,
    ctai_session_pending_rekey_free, ctai_session_seal_frame_into, ctai_sig_key_free,
    ctai_sig_key_prepare, ctai_sig_keygen, ctai_sign_prepared, ctai_stream_opener_free,
    ctai_stream_opener_new_expanded, ctai_stream_opener_open_chunk,
    ctai_stream_opener_open_chunk_into, ctai_stream_sealer_free, ctai_stream_sealer_new,
    ctai_stream_sealer_seal_chunk, ctai_stream_sealer_seal_chunk_into, ctai_verify_fault_hardened,
    ctai_verify_ste_receipt,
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

const fn ctx_entry(key: &'static [u8], val: &'static [u8]) -> CtaiContextEntry {
    CtaiContextEntry {
        key: key.as_ptr(),
        key_len: key.len(),
        val: val.as_ptr(),
        val_len: val.len(),
    }
}

fn encode_standard_object_ctx(tenant: &[u8]) -> OwnedBuf {
    let entries = [
        CtaiContextEntry {
            key: b"tenant".as_ptr(),
            key_len: 6,
            val: tenant.as_ptr(),
            val_len: tenant.len(),
        },
        ctx_entry(b"application", b"billing-service"),
        ctx_entry(b"purpose", b"invoice-storage"),
        ctx_entry(b"record_type", b"ledger-entry"),
        ctx_entry(b"object_id", b"obj-2026-0001"),
        ctx_entry(b"policy_version", b"2026.1"),
    ];
    let mut out = OwnedBuf::new();
    let status = unsafe {
        ctai_context_encode_canonical(
            CTAI_CTX_SCHEMA_STANDARD_OBJECT_V1,
            1,
            entries.as_ptr(),
            entries.len(),
            &mut out.0,
        )
    };
    assert_eq!(status, CTAI_OK);
    assert!(out.as_slice().starts_with(b"CTAI-CTX-v1\0"));
    out
}

#[test]
fn m2_abi_layout_and_constants_match_header() {
    assert_eq!(CTAI_CTX_SCHEMA_CUSTOM, 0);
    assert_eq!(CTAI_CTX_SCHEMA_STANDARD_OBJECT_V1, 1);
    assert_eq!(CTAI_CTX_SCHEMA_STANDARD_RPC_V1, 2);
    assert_eq!(CTAI_DEFAULT_ATOMIC_STREAM_MAX_BYTES, 64 * 1024 * 1024);
    assert_eq!(CTAI_ENV_SEEKABLE_ARCHIVE, 0x08);

    assert_eq!(size_of::<CtaiContextEntry>(), 4 * size_of::<usize>());
    assert_eq!(align_of::<CtaiContextEntry>(), align_of::<usize>());
    assert_eq!(offset_of!(CtaiContextEntry, key), 0);
    assert_eq!(offset_of!(CtaiContextEntry, key_len), size_of::<usize>());
    assert_eq!(offset_of!(CtaiContextEntry, val), 2 * size_of::<usize>());
    assert_eq!(
        offset_of!(CtaiContextEntry, val_len),
        3 * size_of::<usize>()
    );
}

#[test]
fn m2_context_encode_canonical_schemas_and_negative_validation() {
    // 1. Standard object v1 is strictly order-independent
    let entries_a = [
        ctx_entry(b"tenant", b"tenant-alpha"),
        ctx_entry(b"application", b"vault"),
        ctx_entry(b"purpose", b"backup"),
        ctx_entry(b"record_type", b"snapshot"),
        ctx_entry(b"object_id", b"snap-42"),
        ctx_entry(b"policy_version", b"v1"),
        ctx_entry(b"region", b"eu-central-1"),
    ];
    let entries_b = [
        ctx_entry(b"region", b"eu-central-1"),
        ctx_entry(b"policy_version", b"v1"),
        ctx_entry(b"object_id", b"snap-42"),
        ctx_entry(b"record_type", b"snapshot"),
        ctx_entry(b"purpose", b"backup"),
        ctx_entry(b"application", b"vault"),
        ctx_entry(b"tenant", b"tenant-alpha"),
    ];
    let mut aad_a = OwnedBuf::new();
    let mut aad_b = OwnedBuf::new();
    assert_eq!(
        unsafe {
            ctai_context_encode_canonical(
                CTAI_CTX_SCHEMA_STANDARD_OBJECT_V1,
                1,
                entries_a.as_ptr(),
                entries_a.len(),
                &mut aad_a.0,
            )
        },
        CTAI_OK
    );
    assert_eq!(
        unsafe {
            ctai_context_encode_canonical(
                CTAI_CTX_SCHEMA_STANDARD_OBJECT_V1,
                1,
                entries_b.as_ptr(),
                entries_b.len(),
                &mut aad_b.0,
            )
        },
        CTAI_OK
    );
    assert_eq!(aad_a.as_slice(), aad_b.as_slice());

    // 2. Standard RPC v1 accepts 8-byte BE i64 expires_at_unix & not_before_unix
    let exp_be = 1_780_000_000i64.to_be_bytes();
    let nb_be = 1_770_000_000i64.to_be_bytes();
    let rpc_be_entries = [
        ctx_entry(b"tenant", b"acme"),
        ctx_entry(b"application", b"payments"),
        ctx_entry(b"purpose", b"transfer"),
        ctx_entry(b"record_type", b"rpc"),
        ctx_entry(b"object_id", b"tx-77"),
        ctx_entry(b"policy_version", b"1"),
        ctx_entry(b"message_id", b"msg-77"),
        CtaiContextEntry {
            key: b"expires_at_unix".as_ptr(),
            key_len: 15,
            val: exp_be.as_ptr(),
            val_len: exp_be.len(),
        },
        CtaiContextEntry {
            key: b"not_before_unix".as_ptr(),
            key_len: 15,
            val: nb_be.as_ptr(),
            val_len: nb_be.len(),
        },
    ];
    let mut rpc_be_aad = OwnedBuf::new();
    assert_eq!(
        unsafe {
            ctai_context_encode_canonical(
                CTAI_CTX_SCHEMA_STANDARD_RPC_V1,
                1,
                rpc_be_entries.as_ptr(),
                rpc_be_entries.len(),
                &mut rpc_be_aad.0,
            )
        },
        CTAI_OK
    );

    // 3. Standard RPC v1 normalizes ASCII decimal timestamps to canonical 8-byte BE i64 bytes
    let rpc_ascii_entries = [
        ctx_entry(b"tenant", b"acme"),
        ctx_entry(b"application", b"payments"),
        ctx_entry(b"purpose", b"transfer"),
        ctx_entry(b"record_type", b"rpc"),
        ctx_entry(b"object_id", b"tx-77"),
        ctx_entry(b"policy_version", b"1"),
        ctx_entry(b"message_id", b"msg-77"),
        ctx_entry(b"not_before_unix", b"1770000000"),
        ctx_entry(b"expires_at_unix", b"1780000000"),
    ];
    let mut rpc_ascii_aad = OwnedBuf::new();
    assert_eq!(
        unsafe {
            ctai_context_encode_canonical(
                CTAI_CTX_SCHEMA_STANDARD_RPC_V1,
                1,
                rpc_ascii_entries.as_ptr(),
                rpc_ascii_entries.len(),
                &mut rpc_ascii_aad.0,
            )
        },
        CTAI_OK
    );
    assert_eq!(rpc_ascii_aad.as_slice(), rpc_be_aad.as_slice());
    assert!(
        !rpc_ascii_aad
            .as_slice()
            .windows(10)
            .any(|w| w == b"1780000000")
    );

    // 3b. Standard Object v1 and Custom schemas also normalize valid timestamps and reject invalid ones
    let obj_bad_ts = [
        ctx_entry(b"tenant", b"acme"),
        ctx_entry(b"application", b"vault"),
        ctx_entry(b"purpose", b"backup"),
        ctx_entry(b"record_type", b"snapshot"),
        ctx_entry(b"object_id", b"snap-42"),
        ctx_entry(b"policy_version", b"1"),
        ctx_entry(b"expires_at_unix", b"bad-ts"),
    ];
    let mut ts_bad_out = OwnedBuf::new();
    assert_eq!(
        unsafe {
            ctai_context_encode_canonical(
                CTAI_CTX_SCHEMA_STANDARD_OBJECT_V1,
                1,
                obj_bad_ts.as_ptr(),
                obj_bad_ts.len(),
                &mut ts_bad_out.0,
            )
        },
        CTAI_ERR_POLICY_VIOLATION
    );
    let custom_bad_ts = [
        ctx_entry(b"domain", b"custom-service"),
        ctx_entry(b"not_before_unix", b"bad-ts"),
    ];
    assert_eq!(
        unsafe {
            ctai_context_encode_canonical(
                CTAI_CTX_SCHEMA_CUSTOM,
                1,
                custom_bad_ts.as_ptr(),
                custom_bad_ts.len(),
                &mut ts_bad_out.0,
            )
        },
        CTAI_ERR_POLICY_VIOLATION
    );

    // 4. Standard RPC v1 rejects not_before_unix > expires_at_unix (both ASCII and BE)
    let rpc_bad_bounds = [
        ctx_entry(b"tenant", b"acme"),
        ctx_entry(b"application", b"payments"),
        ctx_entry(b"purpose", b"transfer"),
        ctx_entry(b"record_type", b"rpc"),
        ctx_entry(b"object_id", b"tx-79"),
        ctx_entry(b"policy_version", b"1"),
        ctx_entry(b"message_id", b"msg-79"),
        ctx_entry(b"not_before_unix", b"1790000000"),
        ctx_entry(b"expires_at_unix", b"1780000000"),
    ];
    let mut bad_out = OwnedBuf::new();
    assert_eq!(
        unsafe {
            ctai_context_encode_canonical(
                CTAI_CTX_SCHEMA_STANDARD_RPC_V1,
                1,
                rpc_bad_bounds.as_ptr(),
                rpc_bad_bounds.len(),
                &mut bad_out.0,
            )
        },
        CTAI_ERR_POLICY_VIOLATION
    );
    assert!(bad_out.0.ptr.is_null());

    // 5. Standard RPC v1 rejects non-parseable expires_at_unix
    let rpc_bad_exp = [
        ctx_entry(b"tenant", b"acme"),
        ctx_entry(b"application", b"payments"),
        ctx_entry(b"purpose", b"transfer"),
        ctx_entry(b"record_type", b"rpc"),
        ctx_entry(b"object_id", b"tx-80"),
        ctx_entry(b"policy_version", b"1"),
        ctx_entry(b"message_id", b"msg-80"),
        ctx_entry(b"expires_at_unix", b"not-a-unix-ts"),
    ];
    assert_eq!(
        unsafe {
            ctai_context_encode_canonical(
                CTAI_CTX_SCHEMA_STANDARD_RPC_V1,
                1,
                rpc_bad_exp.as_ptr(),
                rpc_bad_exp.len(),
                &mut bad_out.0,
            )
        },
        CTAI_ERR_POLICY_VIOLATION
    );

    // 6. Custom schema with version >= 1 succeeds; version == 0 rejected
    let custom_entries = [ctx_entry(b"domain", b"custom-service")];
    let mut custom_aad = OwnedBuf::new();
    assert_eq!(
        unsafe {
            ctai_context_encode_canonical(
                CTAI_CTX_SCHEMA_CUSTOM,
                3,
                custom_entries.as_ptr(),
                custom_entries.len(),
                &mut custom_aad.0,
            )
        },
        CTAI_OK
    );
    assert_eq!(
        unsafe {
            ctai_context_encode_canonical(
                CTAI_CTX_SCHEMA_CUSTOM,
                0,
                custom_entries.as_ptr(),
                custom_entries.len(),
                &mut bad_out.0,
            )
        },
        CTAI_ERR_POLICY_VIOLATION
    );

    // 7. Wrong schema_version for STANDARD_*_V1 or unknown schema_kind rejected
    assert_eq!(
        unsafe {
            ctai_context_encode_canonical(
                CTAI_CTX_SCHEMA_STANDARD_OBJECT_V1,
                2,
                entries_a.as_ptr(),
                entries_a.len(),
                &mut bad_out.0,
            )
        },
        CTAI_ERR_INVALID_ARGUMENT
    );
    assert_eq!(
        unsafe {
            ctai_context_encode_canonical(
                CTAI_CTX_SCHEMA_STANDARD_RPC_V1,
                2,
                rpc_ascii_entries.as_ptr(),
                rpc_ascii_entries.len(),
                &mut bad_out.0,
            )
        },
        CTAI_ERR_INVALID_ARGUMENT
    );
    assert_eq!(
        unsafe {
            ctai_context_encode_canonical(
                99,
                1,
                custom_entries.as_ptr(),
                custom_entries.len(),
                &mut bad_out.0,
            )
        },
        CTAI_ERR_INVALID_ARGUMENT
    );

    // 8. Missing required key in STANDARD_OBJECT_V1 -> CTAI_ERR_POLICY_VIOLATION
    let missing_required = [
        ctx_entry(b"tenant", b"acme"),
        ctx_entry(b"application", b"vault"),
        ctx_entry(b"purpose", b"backup"),
        ctx_entry(b"record_type", b"snapshot"),
        ctx_entry(b"object_id", b"snap-42"),
    ];
    assert_eq!(
        unsafe {
            ctai_context_encode_canonical(
                CTAI_CTX_SCHEMA_STANDARD_OBJECT_V1,
                1,
                missing_required.as_ptr(),
                missing_required.len(),
                &mut bad_out.0,
            )
        },
        CTAI_ERR_POLICY_VIOLATION
    );

    // 9. Duplicate key rejected
    let dup_entries = [
        ctx_entry(b"tenant", b"acme"),
        ctx_entry(b"tenant", b"other"),
    ];
    let dup_status = unsafe {
        ctai_context_encode_canonical(
            CTAI_CTX_SCHEMA_CUSTOM,
            1,
            dup_entries.as_ptr(),
            dup_entries.len(),
            &mut bad_out.0,
        )
    };
    assert_eq!(dup_status, CTAI_ERR_POLICY_VIOLATION);

    // 10. Non-UTF-8 key, empty key, empty value, empty count, null pointers
    let bad_utf8 = [ctx_entry(&[0xFF, 0xFE], b"val")];
    assert_eq!(
        unsafe {
            ctai_context_encode_canonical(
                CTAI_CTX_SCHEMA_CUSTOM,
                1,
                bad_utf8.as_ptr(),
                bad_utf8.len(),
                &mut bad_out.0,
            )
        },
        CTAI_ERR_INVALID_ARGUMENT
    );
    let empty_val = [ctx_entry(b"k", b"")];
    assert_eq!(
        unsafe {
            ctai_context_encode_canonical(
                CTAI_CTX_SCHEMA_CUSTOM,
                1,
                empty_val.as_ptr(),
                empty_val.len(),
                &mut bad_out.0,
            )
        },
        CTAI_ERR_POLICY_VIOLATION
    );
    let empty_key = [ctx_entry(b"", b"v")];
    assert_eq!(
        unsafe {
            ctai_context_encode_canonical(
                CTAI_CTX_SCHEMA_CUSTOM,
                1,
                empty_key.as_ptr(),
                empty_key.len(),
                &mut bad_out.0,
            )
        },
        CTAI_ERR_POLICY_VIOLATION
    );
    assert_eq!(
        unsafe {
            ctai_context_encode_canonical(
                CTAI_CTX_SCHEMA_CUSTOM,
                1,
                custom_entries.as_ptr(),
                0,
                &mut bad_out.0,
            )
        },
        CTAI_ERR_POLICY_VIOLATION
    );
    assert_eq!(
        unsafe {
            ctai_context_encode_canonical(CTAI_CTX_SCHEMA_CUSTOM, 1, ptr::null(), 1, &mut bad_out.0)
        },
        CTAI_ERR_NULL_POINTER
    );
    assert_eq!(
        unsafe {
            ctai_context_encode_canonical(
                CTAI_CTX_SCHEMA_CUSTOM,
                1,
                custom_entries.as_ptr(),
                custom_entries.len(),
                ptr::null_mut(),
            )
        },
        CTAI_ERR_NULL_POINTER
    );
}

#[test]
fn m2_authenticated_object_downgrade_tenant_swap_and_ste_receipt_both_v1_suites() {
    let cases = [
        (
            CTAI_SUITE_SOVEREIGN_MAX_FRODO,
            CTAI_POLICY_PRODUCTION_V1_SOVEREIGN,
            CTAI_SUITE_INTEROP_XWING,
        ),
        (
            CTAI_SUITE_INTEROP_XWING,
            CTAI_POLICY_PRODUCTION_V1_COMPACT,
            CTAI_SUITE_SOVEREIGN_MAX_FRODO,
        ),
    ];

    for (suite_id, preset, other_suite) in cases {
        // Deliberately pass require_sender_signature = 0 to prove authenticated object APIs
        // unconditionally enforce mandatory sender authentication.
        let pol = policy(preset, 1, 0);

        let mut recip_seed = [0u8; CTAI_SEED_BYTES];
        let mut recip_ek = OwnedBuf::new();
        assert_eq!(
            unsafe { ctai_kem_keygen(suite_id, 4, recip_seed.as_mut_ptr(), &mut recip_ek.0) },
            CTAI_OK
        );

        let mut other_recip_seed = [0u8; CTAI_SEED_BYTES];
        let mut other_recip_ek = OwnedBuf::new();
        assert_eq!(
            unsafe {
                ctai_kem_keygen(
                    suite_id,
                    4,
                    other_recip_seed.as_mut_ptr(),
                    &mut other_recip_ek.0,
                )
            },
            CTAI_OK
        );

        let mut sender_seed = [0u8; CTAI_SEED_BYTES];
        let mut sender_vk = OwnedBuf::new();
        assert_eq!(
            unsafe { ctai_sig_keygen(suite_id, 5, sender_seed.as_mut_ptr(), &mut sender_vk.0) },
            CTAI_OK
        );

        let mut other_sender_seed = [0u8; CTAI_SEED_BYTES];
        let mut other_sender_vk = OwnedBuf::new();
        assert_eq!(
            unsafe {
                ctai_sig_keygen(
                    suite_id,
                    5,
                    other_sender_seed.as_mut_ptr(),
                    &mut other_sender_vk.0,
                )
            },
            CTAI_OK
        );

        let mut recip_dk: *mut CtaiExpandedKemKey = ptr::null_mut();
        assert_eq!(
            unsafe { ctai_kem_key_expand(suite_id, recip_seed.as_ptr(), 4, &mut recip_dk) },
            CTAI_OK
        );
        let mut sender_key: *mut CtaiPreparedSigKey = ptr::null_mut();
        assert_eq!(
            unsafe { ctai_sig_key_prepare(suite_id, sender_seed.as_ptr(), 5, &mut sender_key) },
            CTAI_OK
        );

        let ctx_alpha = encode_standard_object_ctx(b"tenant-alpha");
        let ctx_beta = encode_standard_object_ctx(b"tenant-beta");
        let plaintext = b"high-value authenticated enterprise ledger entry";

        // 1. Seal authenticated object
        let mut env = OwnedBuf::new();
        assert_eq!(
            unsafe {
                ctai_seal_authenticated_object_prepared(
                    suite_id,
                    &pol,
                    recip_ek.0.ptr,
                    recip_ek.0.len,
                    sender_key,
                    plaintext.as_ptr(),
                    plaintext.len(),
                    ctx_alpha.0.ptr,
                    ctx_alpha.0.len,
                    &mut env.0,
                )
            },
            CTAI_OK
        );

        // Verify attached signature flag is unconditionally set
        let mut hdr = CtaiHeaderInfo::zeroed();
        assert_eq!(
            unsafe { ctai_inspect_header(env.0.ptr, env.0.len, &mut hdr) },
            CTAI_OK
        );
        assert_eq!(hdr.envelope_type, CTAI_ENV_SINGLE_RECIP);
        assert_eq!(hdr.flags & CTAI_FLAG_ATTACHED_SIG, CTAI_FLAG_ATTACHED_SIG);

        // 2. Open authenticated object
        let mut opened = OwnedBuf::new();
        assert_eq!(
            unsafe {
                ctai_open_authenticated_object_expanded(
                    suite_id,
                    &pol,
                    recip_dk,
                    sender_vk.0.ptr,
                    sender_vk.0.len,
                    env.0.ptr,
                    env.0.len,
                    ctx_alpha.0.ptr,
                    ctx_alpha.0.len,
                    &mut opened.0,
                )
            },
            CTAI_OK
        );
        assert_eq!(opened.as_slice(), plaintext);

        // 3. Open authenticated object WITH third-party non-repudiation receipt
        let mut opened_r = OwnedBuf::new();
        let mut receipt = OwnedBuf::new();
        assert_eq!(
            unsafe {
                ctai_open_authenticated_object_expanded_with_receipt(
                    suite_id,
                    &pol,
                    recip_dk,
                    sender_vk.0.ptr,
                    sender_vk.0.len,
                    env.0.ptr,
                    env.0.len,
                    ctx_alpha.0.ptr,
                    ctx_alpha.0.len,
                    &mut opened_r.0,
                    &mut receipt.0,
                )
            },
            CTAI_OK
        );
        assert_eq!(opened_r.as_slice(), plaintext);
        assert!(receipt.as_slice().starts_with(b"CTAI-RCPT-v1"));

        // 4. Third-party verify receipt with ZERO recipient private key (bound to expected recipient EK)
        assert_eq!(
            unsafe {
                ctai_verify_ste_receipt(
                    suite_id,
                    &pol,
                    sender_vk.0.ptr,
                    sender_vk.0.len,
                    recip_ek.0.ptr,
                    recip_ek.0.len,
                    plaintext.as_ptr(),
                    plaintext.len(),
                    ctx_alpha.0.ptr,
                    ctx_alpha.0.len,
                    receipt.0.ptr,
                    receipt.0.len,
                )
            },
            CTAI_OK
        );

        // 5. Negative receipt checks: wrong recipient EK, null recipient EK, tampered receipt,
        //    tampered plaintext, tenant swap, wrong sender
        assert_eq!(
            unsafe {
                ctai_verify_ste_receipt(
                    suite_id,
                    &pol,
                    sender_vk.0.ptr,
                    sender_vk.0.len,
                    other_recip_ek.0.ptr,
                    other_recip_ek.0.len,
                    plaintext.as_ptr(),
                    plaintext.len(),
                    ctx_alpha.0.ptr,
                    ctx_alpha.0.len,
                    receipt.0.ptr,
                    receipt.0.len,
                )
            },
            CTAI_ERR_AUTHENTICATION_FAILED
        );
        assert_eq!(
            unsafe {
                ctai_verify_ste_receipt(
                    suite_id,
                    &pol,
                    sender_vk.0.ptr,
                    sender_vk.0.len,
                    ptr::null(),
                    0,
                    plaintext.as_ptr(),
                    plaintext.len(),
                    ctx_alpha.0.ptr,
                    ctx_alpha.0.len,
                    receipt.0.ptr,
                    receipt.0.len,
                )
            },
            CTAI_ERR_NULL_POINTER
        );
        let mut tampered_rcpt = receipt.as_slice().to_vec();
        if let Some(last) = tampered_rcpt.last_mut() {
            *last ^= 0x01;
        }
        assert_eq!(
            unsafe {
                ctai_verify_ste_receipt(
                    suite_id,
                    &pol,
                    sender_vk.0.ptr,
                    sender_vk.0.len,
                    recip_ek.0.ptr,
                    recip_ek.0.len,
                    plaintext.as_ptr(),
                    plaintext.len(),
                    ctx_alpha.0.ptr,
                    ctx_alpha.0.len,
                    tampered_rcpt.as_ptr(),
                    tampered_rcpt.len(),
                )
            },
            CTAI_ERR_AUTHENTICATION_FAILED
        );
        let tampered_pt = b"high-value authenticated enterprise ledger entrX";
        assert_eq!(
            unsafe {
                ctai_verify_ste_receipt(
                    suite_id,
                    &pol,
                    sender_vk.0.ptr,
                    sender_vk.0.len,
                    recip_ek.0.ptr,
                    recip_ek.0.len,
                    tampered_pt.as_ptr(),
                    tampered_pt.len(),
                    ctx_alpha.0.ptr,
                    ctx_alpha.0.len,
                    receipt.0.ptr,
                    receipt.0.len,
                )
            },
            CTAI_ERR_AUTHENTICATION_FAILED
        );
        assert_eq!(
            unsafe {
                ctai_verify_ste_receipt(
                    suite_id,
                    &pol,
                    sender_vk.0.ptr,
                    sender_vk.0.len,
                    recip_ek.0.ptr,
                    recip_ek.0.len,
                    plaintext.as_ptr(),
                    plaintext.len(),
                    ctx_beta.0.ptr,
                    ctx_beta.0.len,
                    receipt.0.ptr,
                    receipt.0.len,
                )
            },
            CTAI_ERR_AUTHENTICATION_FAILED
        );
        assert_eq!(
            unsafe {
                ctai_verify_ste_receipt(
                    suite_id,
                    &pol,
                    other_sender_vk.0.ptr,
                    other_sender_vk.0.len,
                    recip_ek.0.ptr,
                    recip_ek.0.len,
                    plaintext.as_ptr(),
                    plaintext.len(),
                    ctx_alpha.0.ptr,
                    ctx_alpha.0.len,
                    receipt.0.ptr,
                    receipt.0.len,
                )
            },
            CTAI_ERR_AUTHENTICATION_FAILED
        );

        // 6. Tenant swap rejected on open
        let mut swap_out = OwnedBuf::new();
        assert_eq!(
            unsafe {
                ctai_open_authenticated_object_expanded(
                    suite_id,
                    &pol,
                    recip_dk,
                    sender_vk.0.ptr,
                    sender_vk.0.len,
                    env.0.ptr,
                    env.0.len,
                    ctx_beta.0.ptr,
                    ctx_beta.0.len,
                    &mut swap_out.0,
                )
            },
            CTAI_ERR_AUTHENTICATION_FAILED
        );
        assert!(swap_out.0.ptr.is_null());

        // 7. Unsigned-envelope downgrade attack rejected with CTAI_ERR_POLICY_VIOLATION
        let mut unsigned_env = OwnedBuf::new();
        assert_eq!(
            unsafe {
                ctai_seal(
                    suite_id,
                    &pol,
                    recip_ek.0.ptr,
                    recip_ek.0.len,
                    ptr::null(),
                    0,
                    plaintext.as_ptr(),
                    plaintext.len(),
                    ctx_alpha.0.ptr,
                    ctx_alpha.0.len,
                    &mut unsigned_env.0,
                )
            },
            CTAI_OK
        );
        let mut downgrade_pt = OwnedBuf::new();
        assert_eq!(
            unsafe {
                ctai_open_authenticated_object_expanded(
                    suite_id,
                    &pol,
                    recip_dk,
                    sender_vk.0.ptr,
                    sender_vk.0.len,
                    unsigned_env.0.ptr,
                    unsigned_env.0.len,
                    ctx_alpha.0.ptr,
                    ctx_alpha.0.len,
                    &mut downgrade_pt.0,
                )
            },
            CTAI_ERR_POLICY_VIOLATION
        );
        let mut downgrade_rcpt = OwnedBuf::new();
        assert_eq!(
            unsafe {
                ctai_open_authenticated_object_expanded_with_receipt(
                    suite_id,
                    &pol,
                    recip_dk,
                    sender_vk.0.ptr,
                    sender_vk.0.len,
                    unsigned_env.0.ptr,
                    unsigned_env.0.len,
                    ctx_alpha.0.ptr,
                    ctx_alpha.0.len,
                    &mut downgrade_pt.0,
                    &mut downgrade_rcpt.0,
                )
            },
            CTAI_ERR_POLICY_VIOLATION
        );

        // 8. Non-canonical raw AAD rejected across all authenticated object & receipt APIs
        let raw_aad = b"raw-non-canonical-aad";
        let mut bad_buf = OwnedBuf::new();
        assert_eq!(
            unsafe {
                ctai_seal_authenticated_object_prepared(
                    suite_id,
                    &pol,
                    recip_ek.0.ptr,
                    recip_ek.0.len,
                    sender_key,
                    plaintext.as_ptr(),
                    plaintext.len(),
                    raw_aad.as_ptr(),
                    raw_aad.len(),
                    &mut bad_buf.0,
                )
            },
            CTAI_ERR_MALFORMED_HEADER
        );
        assert_eq!(
            unsafe {
                ctai_open_authenticated_object_expanded(
                    suite_id,
                    &pol,
                    recip_dk,
                    sender_vk.0.ptr,
                    sender_vk.0.len,
                    env.0.ptr,
                    env.0.len,
                    raw_aad.as_ptr(),
                    raw_aad.len(),
                    &mut bad_buf.0,
                )
            },
            CTAI_ERR_MALFORMED_HEADER
        );
        assert_eq!(
            unsafe {
                ctai_verify_ste_receipt(
                    suite_id,
                    &pol,
                    sender_vk.0.ptr,
                    sender_vk.0.len,
                    recip_ek.0.ptr,
                    recip_ek.0.len,
                    plaintext.as_ptr(),
                    plaintext.len(),
                    raw_aad.as_ptr(),
                    raw_aad.len(),
                    receipt.0.ptr,
                    receipt.0.len,
                )
            },
            CTAI_ERR_MALFORMED_HEADER
        );

        // 9. Mandatory null checks, suite mismatch, and aliasing check
        assert_eq!(
            unsafe {
                ctai_seal_authenticated_object_prepared(
                    suite_id,
                    &pol,
                    recip_ek.0.ptr,
                    recip_ek.0.len,
                    ptr::null(),
                    plaintext.as_ptr(),
                    plaintext.len(),
                    ctx_alpha.0.ptr,
                    ctx_alpha.0.len,
                    &mut bad_buf.0,
                )
            },
            CTAI_ERR_NULL_POINTER
        );
        assert_eq!(
            unsafe {
                ctai_open_authenticated_object_expanded(
                    suite_id,
                    &pol,
                    recip_dk,
                    ptr::null(),
                    0,
                    env.0.ptr,
                    env.0.len,
                    ctx_alpha.0.ptr,
                    ctx_alpha.0.len,
                    &mut bad_buf.0,
                )
            },
            CTAI_ERR_NULL_POINTER
        );
        assert_eq!(
            unsafe {
                ctai_seal_authenticated_object_prepared(
                    other_suite,
                    &pol,
                    recip_ek.0.ptr,
                    recip_ek.0.len,
                    sender_key,
                    plaintext.as_ptr(),
                    plaintext.len(),
                    ctx_alpha.0.ptr,
                    ctx_alpha.0.len,
                    &mut bad_buf.0,
                )
            },
            CTAI_ERR_INVALID_ARGUMENT
        );
        assert_eq!(
            unsafe {
                ctai_open_authenticated_object_expanded(
                    other_suite,
                    &pol,
                    recip_dk,
                    sender_vk.0.ptr,
                    sender_vk.0.len,
                    env.0.ptr,
                    env.0.len,
                    ctx_alpha.0.ptr,
                    ctx_alpha.0.len,
                    &mut bad_buf.0,
                )
            },
            CTAI_ERR_INVALID_ARGUMENT
        );
        let mut aliased = OwnedBuf::new();
        let aliased_ptr = &mut aliased.0 as *mut CtaiBuffer;
        assert_eq!(
            unsafe {
                ctai_open_authenticated_object_expanded_with_receipt(
                    suite_id,
                    &pol,
                    recip_dk,
                    sender_vk.0.ptr,
                    sender_vk.0.len,
                    env.0.ptr,
                    env.0.len,
                    ctx_alpha.0.ptr,
                    ctx_alpha.0.len,
                    aliased_ptr,
                    aliased_ptr,
                )
            },
            CTAI_ERR_INVALID_ARGUMENT
        );

        unsafe {
            ctai_kem_key_free(recip_dk);
            ctai_sig_key_free(sender_key);
        }
    }
}

#[test]
fn m2_atomic_stream_opener_commit_truncation_tamper_cap_and_double_commit() {
    let cases = [
        (
            CTAI_SUITE_SOVEREIGN_MAX_FRODO,
            CTAI_POLICY_PRODUCTION_V1_SOVEREIGN,
            CTAI_SUITE_INTEROP_XWING,
        ),
        (
            CTAI_SUITE_INTEROP_XWING,
            CTAI_POLICY_PRODUCTION_V1_COMPACT,
            CTAI_SUITE_SOVEREIGN_MAX_FRODO,
        ),
    ];

    unsafe { ctai_atomic_stream_opener_free(ptr::null_mut()) };

    for (suite_id, preset, other_suite) in cases {
        let pol = policy(preset, 1, 0);
        let mut recip_seed = [0u8; CTAI_SEED_BYTES];
        let mut recip_ek = OwnedBuf::new();
        assert_eq!(
            unsafe { ctai_kem_keygen(suite_id, 2, recip_seed.as_mut_ptr(), &mut recip_ek.0) },
            CTAI_OK
        );

        let ctx_alpha = encode_standard_object_ctx(b"tenant-alpha");
        let ctx_beta = encode_standard_object_ctx(b"tenant-beta");

        // Seal a 3-chunk stream bound to canonical context AAD
        let mut sealer: *mut CtaiStreamSealer = ptr::null_mut();
        assert_eq!(
            unsafe {
                ctai_stream_sealer_new(
                    suite_id,
                    &pol,
                    recip_ek.0.ptr,
                    recip_ek.0.len,
                    ctx_alpha.0.ptr,
                    ctx_alpha.0.len,
                    &mut sealer,
                )
            },
            CTAI_OK
        );
        let p0 = b"chunk-0:";
        let p1 = b"chunk-1:";
        let p2 = b"chunk-2-final";
        let mut c0 = OwnedBuf::new();
        let mut c1 = OwnedBuf::new();
        let mut c2 = OwnedBuf::new();
        assert_eq!(
            unsafe { ctai_stream_sealer_seal_chunk(sealer, p0.as_ptr(), p0.len(), 0, &mut c0.0) },
            CTAI_OK
        );
        assert_eq!(
            unsafe { ctai_stream_sealer_seal_chunk(sealer, p1.as_ptr(), p1.len(), 0, &mut c1.0) },
            CTAI_OK
        );
        assert_eq!(
            unsafe { ctai_stream_sealer_seal_chunk(sealer, p2.as_ptr(), p2.len(), 1, &mut c2.0) },
            CTAI_OK
        );
        unsafe { ctai_stream_sealer_free(sealer) };

        // 1. Happy path: default cap (0 -> 64 MiB), free recipient_dk BEFORE pushing/committing
        let mut dk_temp: *mut CtaiExpandedKemKey = ptr::null_mut();
        assert_eq!(
            unsafe { ctai_kem_key_expand(suite_id, recip_seed.as_ptr(), 2, &mut dk_temp) },
            CTAI_OK
        );
        let mut opener: *mut CtaiAtomicStreamOpener = ptr::null_mut();
        assert_eq!(
            unsafe {
                ctai_atomic_stream_opener_new_expanded(
                    suite_id,
                    &pol,
                    dk_temp,
                    ctx_alpha.0.ptr,
                    ctx_alpha.0.len,
                    0,
                    &mut opener,
                )
            },
            CTAI_OK
        );
        // Free expanded KEM key early — atomic opener must retain its own Arc safely
        unsafe { ctai_kem_key_free(dk_temp) };

        let mut is_final = 99u8;
        assert_eq!(
            unsafe { ctai_atomic_stream_push_chunk(opener, c0.0.ptr, c0.0.len, &mut is_final) },
            CTAI_OK
        );
        assert_eq!(is_final, 0);
        // out_is_final == NULL is allowed
        assert_eq!(
            unsafe { ctai_atomic_stream_push_chunk(opener, c1.0.ptr, c1.0.len, ptr::null_mut()) },
            CTAI_OK
        );
        assert_eq!(
            unsafe { ctai_atomic_stream_push_chunk(opener, c2.0.ptr, c2.0.len, &mut is_final) },
            CTAI_OK
        );
        assert_eq!(is_final, 1);

        let mut committed = OwnedBuf::new();
        assert_eq!(
            unsafe { ctai_atomic_stream_finish_and_commit(opener, &mut committed.0) },
            CTAI_OK
        );
        assert_eq!(committed.as_slice(), b"chunk-0:chunk-1:chunk-2-final");

        // Double-commit and post-commit push must fail with CTAI_ERR_STREAM_STATE_VIOLATION
        let mut second = OwnedBuf::new();
        assert_eq!(
            unsafe { ctai_atomic_stream_finish_and_commit(opener, &mut second.0) },
            CTAI_ERR_STREAM_STATE_VIOLATION
        );
        assert!(second.0.ptr.is_null());
        assert_eq!(
            unsafe { ctai_atomic_stream_push_chunk(opener, c2.0.ptr, c2.0.len, &mut is_final) },
            CTAI_ERR_STREAM_STATE_VIOLATION
        );
        unsafe { ctai_atomic_stream_opener_free(opener) };

        // Reusable expanded key for negative cases
        let mut dk: *mut CtaiExpandedKemKey = ptr::null_mut();
        assert_eq!(
            unsafe { ctai_kem_key_expand(suite_id, recip_seed.as_ptr(), 2, &mut dk) },
            CTAI_OK
        );

        // 2. Truncated stream (missing final chunk) -> rejected & wiped
        let mut trunc_op: *mut CtaiAtomicStreamOpener = ptr::null_mut();
        assert_eq!(
            unsafe {
                ctai_atomic_stream_opener_new_expanded(
                    suite_id,
                    &pol,
                    dk,
                    ctx_alpha.0.ptr,
                    ctx_alpha.0.len,
                    1024,
                    &mut trunc_op,
                )
            },
            CTAI_OK
        );
        assert_eq!(
            unsafe { ctai_atomic_stream_push_chunk(trunc_op, c0.0.ptr, c0.0.len, &mut is_final) },
            CTAI_OK
        );
        assert_eq!(is_final, 0);
        let mut trunc_out = OwnedBuf::new();
        assert_eq!(
            unsafe { ctai_atomic_stream_finish_and_commit(trunc_op, &mut trunc_out.0) },
            CTAI_ERR_STREAM_STATE_VIOLATION
        );
        assert!(trunc_out.0.ptr.is_null());
        unsafe { ctai_atomic_stream_opener_free(trunc_op) };

        // 3. Mid-stream tamper poisons opener and rejects commit
        let mut tamper_op: *mut CtaiAtomicStreamOpener = ptr::null_mut();
        assert_eq!(
            unsafe {
                ctai_atomic_stream_opener_new_expanded(
                    suite_id,
                    &pol,
                    dk,
                    ctx_alpha.0.ptr,
                    ctx_alpha.0.len,
                    1024,
                    &mut tamper_op,
                )
            },
            CTAI_OK
        );
        assert_eq!(
            unsafe { ctai_atomic_stream_push_chunk(tamper_op, c0.0.ptr, c0.0.len, &mut is_final) },
            CTAI_OK
        );
        let mut bad_c1 = c1.as_slice().to_vec();
        if let Some(last) = bad_c1.last_mut() {
            *last ^= 0x80;
        }
        assert_eq!(
            unsafe {
                ctai_atomic_stream_push_chunk(
                    tamper_op,
                    bad_c1.as_ptr(),
                    bad_c1.len(),
                    &mut is_final,
                )
            },
            CTAI_ERR_AUTHENTICATION_FAILED
        );
        let mut tamper_out = OwnedBuf::new();
        assert_eq!(
            unsafe { ctai_atomic_stream_finish_and_commit(tamper_op, &mut tamper_out.0) },
            CTAI_ERR_STREAM_STATE_VIOLATION
        );
        assert!(tamper_out.0.ptr.is_null());
        unsafe { ctai_atomic_stream_opener_free(tamper_op) };

        // 4. Bounded memory cap enforcement
        let mut cap_op: *mut CtaiAtomicStreamOpener = ptr::null_mut();
        assert_eq!(
            unsafe {
                ctai_atomic_stream_opener_new_expanded(
                    suite_id,
                    &pol,
                    dk,
                    ctx_alpha.0.ptr,
                    ctx_alpha.0.len,
                    10,
                    &mut cap_op,
                )
            },
            CTAI_OK
        );
        assert_eq!(
            unsafe { ctai_atomic_stream_push_chunk(cap_op, c0.0.ptr, c0.0.len, &mut is_final) },
            CTAI_OK
        );
        assert_eq!(
            unsafe { ctai_atomic_stream_push_chunk(cap_op, c1.0.ptr, c1.0.len, &mut is_final) },
            CTAI_ERR_STREAM_STATE_VIOLATION
        );
        let mut cap_out = OwnedBuf::new();
        assert_eq!(
            unsafe { ctai_atomic_stream_finish_and_commit(cap_op, &mut cap_out.0) },
            CTAI_ERR_STREAM_STATE_VIOLATION
        );
        unsafe { ctai_atomic_stream_opener_free(cap_op) };

        // 5. Tenant swap rejected on chunk 0
        let mut swap_op: *mut CtaiAtomicStreamOpener = ptr::null_mut();
        assert_eq!(
            unsafe {
                ctai_atomic_stream_opener_new_expanded(
                    suite_id,
                    &pol,
                    dk,
                    ctx_beta.0.ptr,
                    ctx_beta.0.len,
                    1024,
                    &mut swap_op,
                )
            },
            CTAI_OK
        );
        assert_eq!(
            unsafe { ctai_atomic_stream_push_chunk(swap_op, c0.0.ptr, c0.0.len, &mut is_final) },
            CTAI_ERR_AUTHENTICATION_FAILED
        );
        unsafe { ctai_atomic_stream_opener_free(swap_op) };

        // 6. Non-canonical raw AAD, suite mismatch, require_sender_signature rejected
        let raw_aad = b"unstructured-stream-aad";
        let mut bad_op: *mut CtaiAtomicStreamOpener = ptr::null_mut();
        assert_eq!(
            unsafe {
                ctai_atomic_stream_opener_new_expanded(
                    suite_id,
                    &pol,
                    dk,
                    raw_aad.as_ptr(),
                    raw_aad.len(),
                    0,
                    &mut bad_op,
                )
            },
            CTAI_ERR_MALFORMED_HEADER
        );
        assert!(bad_op.is_null());
        assert_eq!(
            unsafe {
                ctai_atomic_stream_opener_new_expanded(
                    other_suite,
                    &pol,
                    dk,
                    ctx_alpha.0.ptr,
                    ctx_alpha.0.len,
                    0,
                    &mut bad_op,
                )
            },
            CTAI_ERR_INVALID_ARGUMENT
        );
        let sig_pol = policy(preset, 1, 1);
        assert_eq!(
            unsafe {
                ctai_atomic_stream_opener_new_expanded(
                    suite_id,
                    &sig_pol,
                    dk,
                    ctx_alpha.0.ptr,
                    ctx_alpha.0.len,
                    0,
                    &mut bad_op,
                )
            },
            CTAI_ERR_POLICY_VIOLATION
        );

        unsafe { ctai_kem_key_free(dk) };
    }
}

#[test]
fn m2_verify_fault_hardened_attached_detached_and_tamper_both_v1_suites() {
    let cases = [
        (
            CTAI_SUITE_SOVEREIGN_MAX_FRODO,
            CTAI_POLICY_PRODUCTION_V1_SOVEREIGN,
        ),
        (CTAI_SUITE_INTEROP_XWING, CTAI_POLICY_PRODUCTION_V1_COMPACT),
    ];

    for (suite_id, preset) in cases {
        let pol = policy(preset, 1, 0);
        let mut sender_seed = [0u8; CTAI_SEED_BYTES];
        let mut sender_vk = OwnedBuf::new();
        assert_eq!(
            unsafe { ctai_sig_keygen(suite_id, 6, sender_seed.as_mut_ptr(), &mut sender_vk.0) },
            CTAI_OK
        );
        let mut sig_key: *mut CtaiPreparedSigKey = ptr::null_mut();
        assert_eq!(
            unsafe { ctai_sig_key_prepare(suite_id, sender_seed.as_ptr(), 6, &mut sig_key) },
            CTAI_OK
        );

        let payload = b"firmware-release-manifest-v1";
        let aad = b"release-channel=prod";

        // 1. Attached 0x03 Signed envelope
        let mut attached_env = OwnedBuf::new();
        assert_eq!(
            unsafe {
                ctai_sign_prepared(
                    sig_key,
                    &pol,
                    payload.as_ptr(),
                    payload.len(),
                    aad.as_ptr(),
                    aad.len(),
                    0,
                    &mut attached_env.0,
                )
            },
            CTAI_OK
        );
        let mut out_payload = OwnedBuf::new();
        assert_eq!(
            unsafe {
                ctai_verify_fault_hardened(
                    suite_id,
                    &pol,
                    sender_vk.0.ptr,
                    sender_vk.0.len,
                    attached_env.0.ptr,
                    attached_env.0.len,
                    ptr::null(),
                    0,
                    aad.as_ptr(),
                    aad.len(),
                    &mut out_payload.0,
                )
            },
            CTAI_OK
        );
        assert_eq!(out_payload.as_slice(), payload);

        // Tampered attached envelope rejected
        if let Some(last) = attached_env.as_mut_slice().last_mut() {
            *last ^= 0x01;
        }
        let mut bad_out = OwnedBuf::new();
        assert_eq!(
            unsafe {
                ctai_verify_fault_hardened(
                    suite_id,
                    &pol,
                    sender_vk.0.ptr,
                    sender_vk.0.len,
                    attached_env.0.ptr,
                    attached_env.0.len,
                    ptr::null(),
                    0,
                    aad.as_ptr(),
                    aad.len(),
                    &mut bad_out.0,
                )
            },
            CTAI_ERR_AUTHENTICATION_FAILED
        );
        assert!(bad_out.0.ptr.is_null());

        // 2. Detached 0x03 Signed envelope
        let mut detached_env = OwnedBuf::new();
        assert_eq!(
            unsafe {
                ctai_sign_prepared(
                    sig_key,
                    &pol,
                    payload.as_ptr(),
                    payload.len(),
                    aad.as_ptr(),
                    aad.len(),
                    1,
                    &mut detached_env.0,
                )
            },
            CTAI_OK
        );
        let mut det_out = OwnedBuf::new();
        assert_eq!(
            unsafe {
                ctai_verify_fault_hardened(
                    suite_id,
                    &pol,
                    sender_vk.0.ptr,
                    sender_vk.0.len,
                    detached_env.0.ptr,
                    detached_env.0.len,
                    payload.as_ptr(),
                    payload.len(),
                    aad.as_ptr(),
                    aad.len(),
                    &mut det_out.0,
                )
            },
            CTAI_OK
        );
        assert!(det_out.0.ptr.is_null());

        // Detached verify with out_payload == NULL also succeeds
        assert_eq!(
            unsafe {
                ctai_verify_fault_hardened(
                    suite_id,
                    &pol,
                    sender_vk.0.ptr,
                    sender_vk.0.len,
                    detached_env.0.ptr,
                    detached_env.0.len,
                    payload.as_ptr(),
                    payload.len(),
                    aad.as_ptr(),
                    aad.len(),
                    ptr::null_mut(),
                )
            },
            CTAI_OK
        );

        // Tampered detached payload & wrong AAD rejected
        let bad_payload = b"firmware-release-manifest-v2";
        assert_eq!(
            unsafe {
                ctai_verify_fault_hardened(
                    suite_id,
                    &pol,
                    sender_vk.0.ptr,
                    sender_vk.0.len,
                    detached_env.0.ptr,
                    detached_env.0.len,
                    bad_payload.as_ptr(),
                    bad_payload.len(),
                    aad.as_ptr(),
                    aad.len(),
                    ptr::null_mut(),
                )
            },
            CTAI_ERR_AUTHENTICATION_FAILED
        );
        let wrong_aad = b"release-channel=dev";
        assert_eq!(
            unsafe {
                ctai_verify_fault_hardened(
                    suite_id,
                    &pol,
                    sender_vk.0.ptr,
                    sender_vk.0.len,
                    detached_env.0.ptr,
                    detached_env.0.len,
                    payload.as_ptr(),
                    payload.len(),
                    wrong_aad.as_ptr(),
                    wrong_aad.len(),
                    ptr::null_mut(),
                )
            },
            CTAI_ERR_AUTHENTICATION_FAILED
        );

        unsafe { ctai_sig_key_free(sig_key) };
    }
}

#[test]
fn m2_context_rpc_rust_parity_boundary_timestamps_and_disjointness() {
    // 1. Byte-for-byte parity with Rust ExpectedContextBuilder for STANDARD_RPC_V1 BE timestamps
    let exp = 1_780_000_000i64;
    let nb = 1_770_000_000i64;
    let rpc_schema = RequiredContextSchema::standard_rpc_v1();
    let rust_aad_res = ExpectedContext::builder(&rpc_schema)
        .set("tenant", b"acme")
        .set("application", b"orders")
        .set("purpose", b"rpc-call")
        .set("record_type", b"frame")
        .set("object_id", b"rpc-1")
        .set("policy_version", b"2026.1")
        .set("message_id", b"msg-1")
        .not_before_unix_s(nb)
        .expires_at_unix_s(exp)
        .build()
        .and_then(|c| c.to_canonical_aad());
    assert!(rust_aad_res.is_ok());
    let rust_aad = rust_aad_res.unwrap_or_default();

    let exp_be = exp.to_be_bytes();
    let nb_be = nb.to_be_bytes();
    let c_entries = [
        ctx_entry(b"message_id", b"msg-1"),
        ctx_entry(b"policy_version", b"2026.1"),
        ctx_entry(b"object_id", b"rpc-1"),
        ctx_entry(b"record_type", b"frame"),
        ctx_entry(b"purpose", b"rpc-call"),
        ctx_entry(b"application", b"orders"),
        ctx_entry(b"tenant", b"acme"),
        CtaiContextEntry {
            key: b"expires_at_unix".as_ptr(),
            key_len: 15,
            val: exp_be.as_ptr(),
            val_len: exp_be.len(),
        },
        CtaiContextEntry {
            key: b"not_before_unix".as_ptr(),
            key_len: 15,
            val: nb_be.as_ptr(),
            val_len: nb_be.len(),
        },
    ];
    let mut ffi_aad = OwnedBuf::new();
    assert_eq!(
        unsafe {
            ctai_context_encode_canonical(
                CTAI_CTX_SCHEMA_STANDARD_RPC_V1,
                1,
                c_entries.as_ptr(),
                c_entries.len(),
                &mut ffi_aad.0,
            )
        },
        CTAI_OK
    );
    assert_eq!(ffi_aad.as_slice(), rust_aad.as_slice());

    // 2. BE not_before_unix > expires_at_unix rejected
    let bad_nb_be = (exp + 1).to_be_bytes();
    let bad_be_entries = [
        ctx_entry(b"tenant", b"acme"),
        ctx_entry(b"application", b"orders"),
        ctx_entry(b"purpose", b"rpc-call"),
        ctx_entry(b"record_type", b"frame"),
        ctx_entry(b"object_id", b"rpc-2"),
        ctx_entry(b"policy_version", b"2026.1"),
        ctx_entry(b"message_id", b"msg-2"),
        CtaiContextEntry {
            key: b"expires_at_unix".as_ptr(),
            key_len: 15,
            val: exp_be.as_ptr(),
            val_len: exp_be.len(),
        },
        CtaiContextEntry {
            key: b"not_before_unix".as_ptr(),
            key_len: 15,
            val: bad_nb_be.as_ptr(),
            val_len: bad_nb_be.len(),
        },
    ];
    let mut out_bad = OwnedBuf::new();
    assert_eq!(
        unsafe {
            ctai_context_encode_canonical(
                CTAI_CTX_SCHEMA_STANDARD_RPC_V1,
                1,
                bad_be_entries.as_ptr(),
                bad_be_entries.len(),
                &mut out_bad.0,
            )
        },
        CTAI_ERR_POLICY_VIOLATION
    );

    // 3. i64::MIN / i64::MAX ASCII decimal accepted; overflow rejected in STANDARD_RPC_V1
    let extreme_entries = [
        ctx_entry(b"tenant", b"acme"),
        ctx_entry(b"application", b"orders"),
        ctx_entry(b"purpose", b"rpc-call"),
        ctx_entry(b"record_type", b"frame"),
        ctx_entry(b"object_id", b"rpc-3"),
        ctx_entry(b"policy_version", b"2026.1"),
        ctx_entry(b"message_id", b"msg-3"),
        ctx_entry(b"not_before_unix", b"-9223372036854775808"),
        ctx_entry(b"expires_at_unix", b"9223372036854775807"),
    ];
    let mut extreme_aad = OwnedBuf::new();
    assert_eq!(
        unsafe {
            ctai_context_encode_canonical(
                CTAI_CTX_SCHEMA_STANDARD_RPC_V1,
                1,
                extreme_entries.as_ptr(),
                extreme_entries.len(),
                &mut extreme_aad.0,
            )
        },
        CTAI_OK
    );
    let overflow_entries = [
        ctx_entry(b"tenant", b"acme"),
        ctx_entry(b"application", b"orders"),
        ctx_entry(b"purpose", b"rpc-call"),
        ctx_entry(b"record_type", b"frame"),
        ctx_entry(b"object_id", b"rpc-4"),
        ctx_entry(b"policy_version", b"2026.1"),
        ctx_entry(b"message_id", b"msg-4"),
        ctx_entry(b"expires_at_unix", b"9223372036854775808"),
    ];
    assert_eq!(
        unsafe {
            ctai_context_encode_canonical(
                CTAI_CTX_SCHEMA_STANDARD_RPC_V1,
                1,
                overflow_entries.as_ptr(),
                overflow_entries.len(),
                &mut out_bad.0,
            )
        },
        CTAI_ERR_POLICY_VIOLATION
    );

    // 4. ASCII decimal RPC context works end-to-end with empty plaintext & receipt verification
    let pol = policy(CTAI_POLICY_PRODUCTION_V1_COMPACT, 1, 0);
    let mut recip_seed = [0u8; CTAI_SEED_BYTES];
    let mut recip_ek = OwnedBuf::new();
    let mut sender_seed = [0u8; CTAI_SEED_BYTES];
    let mut sender_vk = OwnedBuf::new();
    assert_eq!(
        unsafe {
            ctai_kem_keygen(
                CTAI_SUITE_INTEROP_XWING,
                1,
                recip_seed.as_mut_ptr(),
                &mut recip_ek.0,
            )
        },
        CTAI_OK
    );
    assert_eq!(
        unsafe {
            ctai_sig_keygen(
                CTAI_SUITE_INTEROP_XWING,
                1,
                sender_seed.as_mut_ptr(),
                &mut sender_vk.0,
            )
        },
        CTAI_OK
    );
    let mut dk: *mut CtaiExpandedKemKey = ptr::null_mut();
    let mut sk: *mut CtaiPreparedSigKey = ptr::null_mut();
    assert_eq!(
        unsafe { ctai_kem_key_expand(CTAI_SUITE_INTEROP_XWING, recip_seed.as_ptr(), 1, &mut dk) },
        CTAI_OK
    );
    assert_eq!(
        unsafe { ctai_sig_key_prepare(CTAI_SUITE_INTEROP_XWING, sender_seed.as_ptr(), 1, &mut sk) },
        CTAI_OK
    );
    let mut empty_pt_env = OwnedBuf::new();
    assert_eq!(
        unsafe {
            ctai_seal_authenticated_object_prepared(
                CTAI_SUITE_INTEROP_XWING,
                &pol,
                recip_ek.0.ptr,
                recip_ek.0.len,
                sk,
                ptr::null(),
                0,
                extreme_aad.0.ptr,
                extreme_aad.0.len,
                &mut empty_pt_env.0,
            )
        },
        CTAI_OK
    );
    let mut out_pt = OwnedBuf::new();
    let mut out_rcpt = OwnedBuf::new();
    assert_eq!(
        unsafe {
            ctai_open_authenticated_object_expanded_with_receipt(
                CTAI_SUITE_INTEROP_XWING,
                &pol,
                dk,
                sender_vk.0.ptr,
                sender_vk.0.len,
                empty_pt_env.0.ptr,
                empty_pt_env.0.len,
                extreme_aad.0.ptr,
                extreme_aad.0.len,
                &mut out_pt.0,
                &mut out_rcpt.0,
            )
        },
        CTAI_OK
    );
    assert!(out_pt.as_slice().is_empty());
    assert_eq!(
        unsafe {
            ctai_verify_ste_receipt(
                CTAI_SUITE_INTEROP_XWING,
                &pol,
                sender_vk.0.ptr,
                sender_vk.0.len,
                recip_ek.0.ptr,
                recip_ek.0.len,
                ptr::null(),
                0,
                extreme_aad.0.ptr,
                extreme_aad.0.len,
                out_rcpt.0.ptr,
                out_rcpt.0.len,
            )
        },
        CTAI_OK
    );

    // 5. Out-of-bounds max_output_bytes (> 256 MiB) is rejected fail-closed with INVALID_ARGUMENT
    let mut over_cap_op: *mut CtaiAtomicStreamOpener = ptr::null_mut();
    assert_eq!(
        unsafe {
            ctai_atomic_stream_opener_new_expanded(
                CTAI_SUITE_INTEROP_XWING,
                &pol,
                dk,
                extreme_aad.0.ptr,
                extreme_aad.0.len,
                256 * 1024 * 1024 + 1,
                &mut over_cap_op,
            )
        },
        CTAI_ERR_INVALID_ARGUMENT
    );
    assert!(over_cap_op.is_null());

    assert_eq!(
        unsafe { ctai_atomic_stream_push_chunk(ptr::null_mut(), ptr::null(), 0, ptr::null_mut()) },
        CTAI_ERR_NULL_POINTER
    );
    assert_eq!(
        unsafe { ctai_atomic_stream_finish_and_commit(ptr::null_mut(), &mut out_pt.0) },
        CTAI_ERR_NULL_POINTER
    );
    assert_eq!(
        unsafe {
            ctai_verify_fault_hardened(
                CTAI_SUITE_INTEROP_XWING,
                &pol,
                ptr::null(),
                0,
                ptr::null(),
                0,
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
            ctai_verify_fault_hardened(
                0xFFFF,
                &pol,
                sender_vk.0.ptr,
                sender_vk.0.len,
                ptr::null(),
                0,
                ptr::null(),
                0,
                ptr::null(),
                0,
                ptr::null_mut(),
            )
        },
        CTAI_ERR_INVALID_ARGUMENT
    );

    // 6. Overlapping out_aad with entry value bytes is rejected with CTAI_ERR_INVALID_ARGUMENT
    let mut alias_buf = CtaiBuffer::empty();
    let alias_entry = [CtaiContextEntry {
        key: b"domain".as_ptr(),
        key_len: 6,
        val: (&alias_buf as *const CtaiBuffer).cast::<u8>(),
        val_len: size_of::<CtaiBuffer>(),
    }];
    assert_eq!(
        unsafe {
            ctai_context_encode_canonical(
                CTAI_CTX_SCHEMA_CUSTOM,
                1,
                alias_entry.as_ptr(),
                alias_entry.len(),
                &mut alias_buf,
            )
        },
        CTAI_ERR_INVALID_ARGUMENT
    );

    unsafe {
        ctai_kem_key_free(dk);
        ctai_sig_key_free(sk);
    }
}

#[test]
fn m2_ffi_handle_vs_input_aliasing_rejected_safely() {
    let suite = CTAI_SUITE_INTEROP_XWING;
    let pol_v1 = policy(CTAI_POLICY_PRODUCTION_V1_COMPACT, 1, 0);
    let pol_sess = policy(CTAI_POLICY_INTEROP_XWING, 1, 0);

    let mut recip_seed = [0u8; CTAI_SEED_BYTES];
    let mut recip_ek = OwnedBuf::new();
    assert_eq!(
        unsafe { ctai_kem_keygen(suite, 1, recip_seed.as_mut_ptr(), &mut recip_ek.0) },
        CTAI_OK
    );
    let mut dk: *mut CtaiExpandedKemKey = ptr::null_mut();
    assert_eq!(
        unsafe { ctai_kem_key_expand(suite, recip_seed.as_ptr(), 1, &mut dk) },
        CTAI_OK
    );
    let ctx = encode_standard_object_ctx(b"alias-tenant");

    // 1. StreamSealer: handle overlapping input plaintext rejected on seal_chunk & seal_chunk_into
    let mut sealer: *mut CtaiStreamSealer = ptr::null_mut();
    assert_eq!(
        unsafe {
            ctai_stream_sealer_new(
                suite,
                &pol_v1,
                recip_ek.0.ptr,
                recip_ek.0.len,
                ctx.0.ptr,
                ctx.0.len,
                &mut sealer,
            )
        },
        CTAI_OK
    );
    let mut chunk_out = OwnedBuf::new();
    assert_eq!(
        unsafe {
            ctai_stream_sealer_seal_chunk(sealer, sealer.cast::<u8>(), 4, 0, &mut chunk_out.0)
        },
        CTAI_ERR_INVALID_ARGUMENT
    );
    let mut out_buf = [0u8; 4096];
    let mut out_len = 0usize;
    assert_eq!(
        unsafe {
            ctai_stream_sealer_seal_chunk_into(
                sealer,
                sealer.cast::<u8>(),
                4,
                0,
                out_buf.as_mut_ptr(),
                out_buf.len(),
                &mut out_len,
            )
        },
        CTAI_ERR_INVALID_ARGUMENT
    );
    assert_eq!(
        unsafe {
            ctai_stream_sealer_seal_chunk_into(
                sealer,
                b"ok".as_ptr(),
                2,
                0,
                sealer.cast::<u8>(),
                4,
                &mut out_len,
            )
        },
        CTAI_ERR_INVALID_ARGUMENT
    );
    unsafe { ctai_stream_sealer_free(sealer) };

    // 2. StreamOpener: handle overlapping input chunk rejected on open_chunk & open_chunk_into
    let mut opener: *mut CtaiStreamOpener = ptr::null_mut();
    assert_eq!(
        unsafe { ctai_stream_opener_new_expanded(dk, &pol_v1, ctx.0.ptr, ctx.0.len, &mut opener) },
        CTAI_OK
    );
    let mut pt_out = OwnedBuf::new();
    assert_eq!(
        unsafe { ctai_stream_opener_open_chunk(opener, opener.cast::<u8>(), 4, &mut pt_out.0) },
        CTAI_ERR_INVALID_ARGUMENT
    );
    assert_eq!(
        unsafe {
            ctai_stream_opener_open_chunk_into(
                opener,
                opener.cast::<u8>(),
                4,
                out_buf.as_mut_ptr(),
                out_buf.len(),
                &mut out_len,
            )
        },
        CTAI_ERR_INVALID_ARGUMENT
    );
    unsafe { ctai_stream_opener_free(opener) };

    // 3. AtomicStreamOpener: handle overlapping input chunk rejected on push_chunk
    let mut atomic: *mut CtaiAtomicStreamOpener = ptr::null_mut();
    assert_eq!(
        unsafe {
            ctai_atomic_stream_opener_new_expanded(
                suite,
                &pol_v1,
                dk,
                ctx.0.ptr,
                ctx.0.len,
                0,
                &mut atomic,
            )
        },
        CTAI_OK
    );
    let mut is_final = 0u8;
    assert_eq!(
        unsafe { ctai_atomic_stream_push_chunk(atomic, atomic.cast::<u8>(), 4, &mut is_final) },
        CTAI_ERR_INVALID_ARGUMENT
    );
    unsafe { ctai_atomic_stream_opener_free(atomic) };

    // 4. SessionPending & SessionChannel: handle overlapping inputs rejected across finish, frame_into, rekey
    let mut pending: *mut CtaiSessionPending = ptr::null_mut();
    let mut ch_hello = OwnedBuf::new();
    assert_eq!(
        unsafe {
            ctai_session_initiate(
                suite,
                &pol_sess,
                recip_ek.0.ptr,
                recip_ek.0.len,
                ptr::null(),
                0,
                &mut pending,
                &mut ch_hello.0,
            )
        },
        CTAI_OK
    );
    let mut dummy_chan: *mut CtaiSessionChannel = ptr::null_mut();
    assert_eq!(
        unsafe { ctai_session_finish_initiator(pending, pending.cast::<u8>(), 4, &mut dummy_chan) },
        CTAI_ERR_INVALID_ARGUMENT
    );
    assert!(dummy_chan.is_null());

    let mut resp_chan: *mut CtaiSessionChannel = ptr::null_mut();
    let mut sh_hello = OwnedBuf::new();
    assert_eq!(
        unsafe {
            ctai_session_accept_expanded(
                suite,
                &pol_sess,
                dk,
                ch_hello.0.ptr,
                ch_hello.0.len,
                ptr::null(),
                0,
                &mut resp_chan,
                &mut sh_hello.0,
            )
        },
        CTAI_OK
    );
    let mut init_chan: *mut CtaiSessionChannel = ptr::null_mut();
    assert_eq!(
        unsafe {
            ctai_session_finish_initiator(pending, sh_hello.0.ptr, sh_hello.0.len, &mut init_chan)
        },
        CTAI_OK
    );

    let mut written = 0usize;
    assert_eq!(
        unsafe {
            ctai_session_seal_frame_into(
                init_chan,
                init_chan.cast::<u8>(),
                4,
                out_buf.as_mut_ptr(),
                out_buf.len(),
                &mut written,
            )
        },
        CTAI_ERR_INVALID_ARGUMENT
    );
    assert_eq!(
        unsafe {
            ctai_session_open_frame_into(
                resp_chan,
                resp_chan.cast::<u8>(),
                4,
                out_buf.as_mut_ptr(),
                out_buf.len(),
                &mut written,
            )
        },
        CTAI_ERR_INVALID_ARGUMENT
    );
    let mut pending_rk: *mut CtaiSessionPendingRekey = ptr::null_mut();
    let mut rk_wire = OwnedBuf::new();
    assert_eq!(
        unsafe {
            ctai_session_initiate_pq_rekey(
                init_chan,
                &pol_sess,
                init_chan.cast::<u8>(),
                4,
                &mut pending_rk,
                &mut rk_wire.0,
            )
        },
        CTAI_ERR_INVALID_ARGUMENT
    );
    assert!(pending_rk.is_null());

    unsafe {
        ctai_session_pending_rekey_free(pending_rk);
        ctai_session_channel_free(init_chan);
        ctai_session_channel_free(resp_chan);
        ctai_session_pending_free(pending);
        ctai_kem_key_free(dk);
    }
}

#[test]
fn m2_ffi_context_out_aad_init_and_misaligned_policy_rejected() {
    // 1. ctai_context_encode_canonical initializes *out_aad = empty BEFORE returning entry errors
    let bad_entry = [CtaiContextEntry {
        key: ptr::null(),
        key_len: 4,
        val: b"val".as_ptr(),
        val_len: 3,
    }];
    let mut stale_out = CtaiBuffer {
        ptr: core::ptr::without_provenance_mut(0x1000),
        len: 7,
        cap: 7,
    };
    let status = unsafe {
        ctai_context_encode_canonical(
            CTAI_CTX_SCHEMA_CUSTOM,
            1,
            bad_entry.as_ptr(),
            bad_entry.len(),
            &mut stale_out,
        )
    };
    assert_eq!(status, CTAI_ERR_NULL_POINTER);
    assert!(stale_out.ptr.is_null());
    assert_eq!(stale_out.len, 0);
    assert_eq!(stale_out.cap, 0);

    // 2. read_policy rejects misaligned CtaiPolicy pointers with CTAI_ERR_INVALID_ARGUMENT
    let valid_pol = policy(CTAI_POLICY_PRODUCTION_V1_COMPACT, 1, 0);
    let mut raw_storage = [0u8; size_of::<CtaiPolicy>() + align_of::<CtaiPolicy>()];
    let base = raw_storage.as_mut_ptr();
    let offset = if (base as usize).is_multiple_of(align_of::<CtaiPolicy>()) {
        1usize
    } else {
        0usize
    };
    let misaligned_ptr = unsafe { base.add(offset) };
    assert_ne!((misaligned_ptr as usize) % align_of::<CtaiPolicy>(), 0);
    unsafe {
        ptr::copy_nonoverlapping(
            (&valid_pol as *const CtaiPolicy).cast::<u8>(),
            misaligned_ptr,
            size_of::<CtaiPolicy>(),
        );
    }
    let mut env_out = OwnedBuf::new();
    let pol_status = unsafe {
        ctai_seal(
            CTAI_SUITE_INTEROP_XWING,
            misaligned_ptr.cast::<CtaiPolicy>(),
            b"ek".as_ptr(),
            2,
            ptr::null(),
            0,
            b"pt".as_ptr(),
            2,
            ptr::null(),
            0,
            &mut env_out.0,
        )
    };
    assert_eq!(pol_status, CTAI_ERR_INVALID_ARGUMENT);
}
