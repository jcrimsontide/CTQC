/**
 * @file timecop_harness.c
 * @brief Gate 5 Valgrind TIMECOP & BINSEC/Rel constant-time harness for CTQC.
 *
 * Links against `libctai_ffi` (`bindings/c/ctai.h`):
 *   - When compiled with `-DCTAI_TIMECOP_VALGRIND`, uses `<valgrind/memcheck.h>` to taint
 *     secret seeds, keys, and plaintexts (`VALGRIND_MAKE_MEM_UNDEFINED`) before invoking
 *     `ctai_kem_keygen`, `ctai_seal`, `ctai_open`, `ctai_multi_open` (anonymous `0x02`),
 *     and `ctai_sign`, then explicitly untaints public outputs (`VALGRIND_MAKE_MEM_DEFINED`).
 *   - Exports unmangled `ctai_binsec_target_*` functions and global secret/public buffers
 *     consumed by `ci/binsec_ct.ini` under `binsec -sse -checkct`.
 */

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "ctai.h"

#ifdef CTAI_TIMECOP_VALGRIND
#include <valgrind/memcheck.h>
#define CTAI_TAINT(ptr, len)                                                     \
    do {                                                                         \
        if ((ptr) != NULL && (len) > 0u) {                                       \
            (void)VALGRIND_MAKE_MEM_UNDEFINED((ptr), (len));                     \
        }                                                                        \
    } while (0)
#define CTAI_UNTAINT(ptr, len)                                                   \
    do {                                                                         \
        if ((ptr) != NULL && (len) > 0u) {                                       \
            (void)VALGRIND_MAKE_MEM_DEFINED((ptr), (len));                       \
        }                                                                        \
    } while (0)
#else
#define CTAI_TAINT(ptr, len) ((void)0)
#define CTAI_UNTAINT(ptr, len) ((void)0)
#endif

#if defined(__GNUC__) || defined(__clang__)
#define CTAI_NOINLINE __attribute__((noinline, used))
#else
#define CTAI_NOINLINE
#endif

/* Helper repetition macros to construct valid canonical 0x0201 wire framing in `.data`. */
#define CTAI_Z16  0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u
#define CTAI_Z32  CTAI_Z16, CTAI_Z16
#define CTAI_Z64  CTAI_Z32, CTAI_Z32
#define CTAI_Z256 CTAI_Z64, CTAI_Z64, CTAI_Z64, CTAI_Z64
#define CTAI_Z1088 CTAI_Z256, CTAI_Z256, CTAI_Z256, CTAI_Z256, CTAI_Z64

/* Canonical X-Wing (0x0201) composite kem_ct framing (1,134 bytes):
 * u16be(0x0201) || u16be(0x0001) || u32be(32) || ct_X[32] || u16be(0x0010) || u32be(1088) || ct_M[1088] */
#define CTAI_XWING_KEM_CT_BYTES                                                  \
    0x02u, 0x01u,                                                                \
    0x00u, 0x01u, 0x00u, 0x00u, 0x00u, 0x20u,                                    \
    0x09u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u,           \
    0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u,              \
    0x00u, 0x10u, 0x00u, 0x00u, 0x04u, 0x40u,                                    \
    CTAI_Z1088

/* --------------------------------------------------------------------------
 * Exported BINSEC/Rel Symbolic Global State (`.data` / `.bss`)
 * -------------------------------------------------------------------------- */

uint8_t ctai_binsec_secret_sk[CTAI_SEED_BYTES] = {
    0x11u, 0x22u, 0x33u, 0x44u, 0x55u, 0x66u, 0x77u, 0x88u
};

uint8_t ctai_binsec_secret_pt[64] = {
    0xA5u, 0x5Au, 0x01u, 0x02u, 0x03u, 0x04u
};

uint8_t ctai_binsec_public_aad[16] = {
    'c', 't', 'a', 'i', '-', 'b', 'i', 'n', 's', 'e', 'c', '-', 'c', 't', '-', '1'
};

/* Valid 0x01 SingleRecip 0x0201 wire envelope (1,254 bytes) in `.data`. */
uint8_t ctai_binsec_public_env[1254] = {
    /* Header (16 B): "CTPQ" || v1 || 0x01 || 0x0201 || epoch=1 || flags=0 || ext_len=0 */
    'C', 'T', 'P', 'Q', 0x01u, 0x01u, 0x02u, 0x01u, 0u, 0u, 0u, 1u, 0u, 0u, 0u, 0u,
    /* kem_ct_len = 1134 (0x0000046E) */
    0x00u, 0x00u, 0x04u, 0x6Eu,
    CTAI_XWING_KEM_CT_BYTES,
    /* aead_nonce (12 B) */
    0x10u, 0x11u, 0x12u, 0x13u, 0x14u, 0x15u, 0x16u, 0x17u, 0x18u, 0x19u, 0x1Au, 0x1Bu,
    /* ciphertext_len = 16 */
    0u, 0u, 0u, 0u, 0u, 0u, 0u, 16u,
    /* ciphertext (16 B) */
    CTAI_Z16,
    /* wire_tag (64 B = 16 B GCM-SIV T_base + 48 B RtC-384 P) */
    CTAI_Z64
};
size_t ctai_binsec_public_env_len = sizeof(ctai_binsec_public_env);

/* Valid 0x02 Anonymous MultiRecip 0x0201 wire envelope (2 slots, 2,538 bytes) in `.data`. */
uint8_t ctai_binsec_public_multi_env[2538] = {
    /* Header (16 B): "CTPQ" || v1 || 0x02 || 0x0201 || epoch=1 || flags=0 || ext_len=0 */
    'C', 'T', 'P', 'Q', 0x01u, 0x02u, 0x02u, 0x01u, 0u, 0u, 0u, 1u, 0u, 0u, 0u, 0u,
    /* aead_nonce (12 B) */
    0x20u, 0x21u, 0x22u, 0x23u, 0x24u, 0x25u, 0x26u, 0x27u, 0x28u, 0x29u, 0x2Au, 0x2Bu,
    /* recip_count = 2 */
    0x00u, 0x02u,
    /* Slot 0: anon tag (16 B) || kem_ct_len (1134) || kem_ct (1134 B) || wrapped_dek (56 B) */
    CTAI_Z16, 0x00u, 0x00u, 0x04u, 0x6Eu, CTAI_XWING_KEM_CT_BYTES, CTAI_Z32, CTAI_Z16, 0u,0u,0u,0u,0u,0u,0u,0u,
    /* Slot 1: anon tag (16 B) || kem_ct_len (1134) || kem_ct (1134 B) || wrapped_dek (56 B) */
    CTAI_Z16, 0x00u, 0x00u, 0x04u, 0x6Eu, CTAI_XWING_KEM_CT_BYTES, CTAI_Z32, CTAI_Z16, 0u,0u,0u,0u,0u,0u,0u,0u,
    /* ciphertext_len = 16 */
    0u, 0u, 0u, 0u, 0u, 0u, 0u, 16u,
    /* ciphertext (16 B) */
    CTAI_Z16,
    /* wire_tag (64 B) */
    CTAI_Z64
};
size_t ctai_binsec_public_multi_env_len = sizeof(ctai_binsec_public_multi_env);

int32_t ctai_binsec_public_status = 0;
static volatile int ctai_binsec_sink = 0;

CTAI_NOINLINE void ctai_binsec_halt(void) {
    ctai_binsec_sink += 1;
}

CTAI_NOINLINE int32_t ctai_binsec_target_open(void) {
    CtaiPolicy pol = { CTAI_POLICY_INTEROP_XWING, 1u, 0u, { 0u, 0u, 0u } };
    CtaiBuffer out_pt = { NULL, 0u, 0u };
    int32_t rc = ctai_open(
        CTAI_SUITE_INTEROP_XWING,
        &pol,
        ctai_binsec_secret_sk,
        1u,
        NULL,
        0u,
        ctai_binsec_public_env,
        ctai_binsec_public_env_len,
        ctai_binsec_public_aad,
        sizeof(ctai_binsec_public_aad),
        &out_pt
    );
    ctai_binsec_public_status = rc;
    ctai_buffer_free(&out_pt);
    ctai_binsec_halt();
    return rc;
}

CTAI_NOINLINE int32_t ctai_binsec_target_multi_open(void) {
    CtaiPolicy pol = { CTAI_POLICY_INTEROP_XWING, 1u, 0u, { 0u, 0u, 0u } };
    CtaiBuffer out_pt = { NULL, 0u, 0u };
    int32_t rc = ctai_multi_open(
        CTAI_SUITE_INTEROP_XWING,
        &pol,
        ctai_binsec_secret_sk,
        1u,
        NULL,
        0u,
        ctai_binsec_public_multi_env,
        ctai_binsec_public_multi_env_len,
        ctai_binsec_public_aad,
        sizeof(ctai_binsec_public_aad),
        &out_pt
    );
    ctai_binsec_public_status = rc;
    ctai_buffer_free(&out_pt);
    ctai_binsec_halt();
    return rc;
}

/* --------------------------------------------------------------------------
 * Valgrind TIMECOP Execution Suite
 * -------------------------------------------------------------------------- */

static int run_timecop_suite(uint16_t suite_id, uint32_t preset) {
    CtaiPolicy pol = { preset, 1u, 0u, { 0u, 0u, 0u } };
    uint8_t recip1_sk[CTAI_SEED_BYTES];
    uint8_t recip2_sk[CTAI_SEED_BYTES];
    uint8_t absent_sk[CTAI_SEED_BYTES];
    uint8_t sender_sk[CTAI_SEED_BYTES];
    CtaiBuffer recip1_ek = { NULL, 0u, 0u };
    CtaiBuffer recip2_ek = { NULL, 0u, 0u };
    CtaiBuffer absent_ek = { NULL, 0u, 0u };
    CtaiBuffer sender_vk = { NULL, 0u, 0u };
    CtaiBuffer sealed_env = { NULL, 0u, 0u };
    CtaiBuffer opened_pt = { NULL, 0u, 0u };
    CtaiBuffer multi_env = { NULL, 0u, 0u };
    CtaiBuffer multi_pt_enrolled = { NULL, 0u, 0u };
    CtaiBuffer multi_pt_absent = { NULL, 0u, 0u };
    CtaiBuffer signed_env = { NULL, 0u, 0u };
    uint8_t plaintext[64];
    CtaiByteSlice recips[2];
    const uint8_t aad[] = "ctai-timecop-aad";
    const size_t aad_len = sizeof(aad) - 1u;
    int32_t rc;
    int status = 0;

    memset(recip1_sk, 0x11, sizeof(recip1_sk));
    memset(recip2_sk, 0x22, sizeof(recip2_sk));
    memset(absent_sk, 0x99, sizeof(absent_sk));
    memset(sender_sk, 0x44, sizeof(sender_sk));
    for (size_t i = 0; i < sizeof(plaintext); ++i) {
        plaintext[i] = (uint8_t)(0xA0u ^ i);
    }

    /* 1. Taint secret seed buffers before keygen; untaint public key outputs */
    CTAI_TAINT(recip1_sk, sizeof(recip1_sk));
    rc = ctai_kem_keygen(suite_id, 1u, recip1_sk, &recip1_ek);
    if (rc != CTAI_OK) {
        fprintf(stderr, "ctai_kem_keygen(1) failed: %d\n", rc);
        status = 1;
        goto cleanup;
    }
    CTAI_UNTAINT(recip1_ek.ptr, recip1_ek.len);

    CTAI_TAINT(recip2_sk, sizeof(recip2_sk));
    rc = ctai_kem_keygen(suite_id, 1u, recip2_sk, &recip2_ek);
    if (rc != CTAI_OK) {
        fprintf(stderr, "ctai_kem_keygen(2) failed: %d\n", rc);
        status = 1;
        goto cleanup;
    }
    CTAI_UNTAINT(recip2_ek.ptr, recip2_ek.len);

    CTAI_TAINT(absent_sk, sizeof(absent_sk));
    rc = ctai_kem_keygen(suite_id, 1u, absent_sk, &absent_ek);
    if (rc != CTAI_OK) {
        fprintf(stderr, "ctai_kem_keygen(absent) failed: %d\n", rc);
        status = 1;
        goto cleanup;
    }
    CTAI_UNTAINT(absent_ek.ptr, absent_ek.len);

    CTAI_TAINT(sender_sk, sizeof(sender_sk));
    rc = ctai_sig_keygen(suite_id, 1u, sender_sk, &sender_vk);
    if (rc != CTAI_OK) {
        fprintf(stderr, "ctai_sig_keygen failed: %d\n", rc);
        status = 1;
        goto cleanup;
    }
    CTAI_UNTAINT(sender_vk.ptr, sender_vk.len);

    /* 2. SingleRecip ctai_seal with tainted secret plaintext; untaint public envelope */
    CTAI_TAINT(plaintext, sizeof(plaintext));
    rc = ctai_seal(
        suite_id,
        &pol,
        recip1_ek.ptr,
        recip1_ek.len,
        NULL,
        0u,
        plaintext,
        sizeof(plaintext),
        aad,
        aad_len,
        &sealed_env
    );
    if (rc != CTAI_OK) {
        fprintf(stderr, "ctai_seal failed: %d\n", rc);
        status = 1;
        goto cleanup;
    }
    CTAI_UNTAINT(sealed_env.ptr, sealed_env.len);

    /* 3. SingleRecip ctai_open with tainted secret seed */
    CTAI_TAINT(recip1_sk, sizeof(recip1_sk));
    rc = ctai_open(
        suite_id,
        &pol,
        recip1_sk,
        1u,
        NULL,
        0u,
        sealed_env.ptr,
        sealed_env.len,
        aad,
        aad_len,
        &opened_pt
    );
    if (rc != CTAI_OK) {
        fprintf(stderr, "ctai_open failed: %d\n", rc);
        status = 1;
        goto cleanup;
    }
    ctai_buffer_free(&opened_pt);

    /* 4. Anonymous MultiRecip seal & ctai_multi_open (enrolled & absent) with tainted seeds */
    recips[0].ptr = recip1_ek.ptr;
    recips[0].len = recip1_ek.len;
    recips[1].ptr = recip2_ek.ptr;
    recips[1].len = recip2_ek.len;

    CTAI_TAINT(plaintext, sizeof(plaintext));
    rc = ctai_multi_seal(
        suite_id,
        &pol,
        recips,
        2u,
        CTAI_RECIPIENT_ANONYMOUS,
        NULL,
        0u,
        plaintext,
        sizeof(plaintext),
        aad,
        aad_len,
        &multi_env
    );
    if (rc != CTAI_OK) {
        fprintf(stderr, "ctai_multi_seal failed: %d\n", rc);
        status = 1;
        goto cleanup;
    }
    CTAI_UNTAINT(multi_env.ptr, multi_env.len);

    CTAI_TAINT(recip2_sk, sizeof(recip2_sk));
    rc = ctai_multi_open(
        suite_id,
        &pol,
        recip2_sk,
        1u,
        NULL,
        0u,
        multi_env.ptr,
        multi_env.len,
        aad,
        aad_len,
        &multi_pt_enrolled
    );
    if (rc != CTAI_OK) {
        fprintf(stderr, "ctai_multi_open(enrolled) failed: %d\n", rc);
        status = 1;
        goto cleanup;
    }
    ctai_buffer_free(&multi_pt_enrolled);

    CTAI_TAINT(absent_sk, sizeof(absent_sk));
    rc = ctai_multi_open(
        suite_id,
        &pol,
        absent_sk,
        1u,
        NULL,
        0u,
        multi_env.ptr,
        multi_env.len,
        aad,
        aad_len,
        &multi_pt_absent
    );
    if (rc != CTAI_ERR_AUTHENTICATION_FAILED) {
        fprintf(stderr, "ctai_multi_open(absent) unexpected rc: %d\n", rc);
        status = 1;
        goto cleanup;
    }

    /* 5. Signed container ctai_sign with tainted signing seed & message; untaint public output */
    CTAI_TAINT(sender_sk, sizeof(sender_sk));
    CTAI_TAINT(plaintext, sizeof(plaintext));
    rc = ctai_sign(
        suite_id,
        &pol,
        sender_sk,
        1u,
        plaintext,
        sizeof(plaintext),
        aad,
        aad_len,
        1u,
        &signed_env
    );
    if (rc != CTAI_OK) {
        fprintf(stderr, "ctai_sign failed: %d\n", rc);
        status = 1;
        goto cleanup;
    }
    CTAI_UNTAINT(signed_env.ptr, signed_env.len);

cleanup:
    ctai_buffer_free(&signed_env);
    ctai_buffer_free(&multi_pt_absent);
    ctai_buffer_free(&multi_pt_enrolled);
    ctai_buffer_free(&multi_env);
    ctai_buffer_free(&opened_pt);
    ctai_buffer_free(&sealed_env);
    ctai_buffer_free(&sender_vk);
    ctai_buffer_free(&absent_ek);
    ctai_buffer_free(&recip2_ek);
    ctai_buffer_free(&recip1_ek);
    return status;
}

int main(void) {
    /* Sanity-check BINSEC entrypoints reach post-header cryptographic paths cleanly */
    if (ctai_binsec_target_open() != CTAI_ERR_AUTHENTICATION_FAILED) {
        fprintf(stderr, "binsec_target_open unexpected status: %d\n", ctai_binsec_public_status);
        return 1;
    }
    if (ctai_binsec_target_multi_open() != CTAI_ERR_AUTHENTICATION_FAILED) {
        fprintf(
            stderr,
            "binsec_target_multi_open unexpected status: %d\n",
            ctai_binsec_public_status
        );
        return 1;
    }

    if (run_timecop_suite(CTAI_SUITE_DEFAULT, CTAI_POLICY_SOVEREIGN_MAX) != 0) {
        return 1;
    }
    if (run_timecop_suite(CTAI_SUITE_INTEROP_XWING, CTAI_POLICY_INTEROP_XWING) != 0) {
        return 1;
    }

    printf("timecop_harness: Valgrind TIMECOP + BINSEC target smoke completed OK\n");
    return 0;
}
