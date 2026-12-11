/**
 * @file quickstart.c
 * @brief End-to-end C99 example exercising CTQC (`ctai-ffi` 0.2.0-alpha.1).
 *
 * Demonstrates:
 *   1. 0x0102 default Single-Recipient StE seal + open + header inspection +
 *      tampered AAD rejection + unsigned downgrade rejection.
 *   2. 0x02 Multi-Recipient Anonymous broadcast (3 recipients + Eve rejected).
 *   3. 0x03 Detached signature (`ctai_sign(..., detached=1)` + `ctai_verify`).
 *   4. 0x04 Streaming (`ctai_stream_sealer_new` -> 3 chunks -> `finish()`, plus
 *      premature `finish()` rejected with `CTAI_ERR_STREAM_STATE_VIOLATION`).
 *   5. 0x0301 CNSA 2.0 rejected by default policy and accepted with explicit
 *      `CTAI_POLICY_CNSA2_STRICT_OPT_IN`.
 *   6. 0x05 SessionChannel (0x0114 cached Matrix A): 1-RTT PQ KEM handshake,
 *      zero-alloc frame seal/open with BUFFER_TOO_SMALL probe, 64-frame key-phase
 *      rotation, and async Triple-Hedge PQ PCS rekey.
 *   7. 0x07 MerkleBatchSigned (0x0102): blinded RFC 9162 Merkle batch signing
 *      with prepared signing key, one-time header verification, O(log2 N)
 *      per-item proof verification, and tampered-leaf rejection.
 */

#include "ctai.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void secure_wipe(uint8_t *buf, size_t len) {
    volatile uint8_t *p = (volatile uint8_t *)buf;
    for (size_t i = 0; i < len; ++i) {
        p[i] = 0u;
    }
}

static int expect_status(const char *step, int32_t actual, int32_t expected) {
    if (actual != expected) {
        fprintf(stderr,
                "[FAIL] %s: got status %d (%s), expected %d (%s)\n",
                step,
                actual,
                ctai_status_message(actual),
                expected,
                ctai_status_message(expected));
        return 0;
    }
    return 1;
}

static int expect_bytes_eq(const char *step,
                           const uint8_t *actual,
                           size_t actual_len,
                           const char *expected) {
    size_t expected_len = strlen(expected);
    if (actual_len != expected_len ||
        (expected_len > 0 && (actual == NULL || memcmp(actual, expected, expected_len) != 0))) {
        fprintf(stderr, "[FAIL] %s: plaintext/payload mismatch\n", step);
        return 0;
    }
    return 1;
}

/* 1. 0x0102 Single-Recipient StE seal + open + inspect + tamper + downgrade */
static int demo_single_recipient_ste(void) {
    int ok = 0;
    uint8_t recip_sk[CTAI_SEED_BYTES] = {0};
    uint8_t sender_sk[CTAI_SEED_BYTES] = {0};
    CtaiBuffer recip_ek = {NULL, 0, 0};
    CtaiBuffer sender_vk = {NULL, 0, 0};
    CtaiBuffer env_ste = {NULL, 0, 0};
    CtaiBuffer env_anon = {NULL, 0, 0};
    CtaiBuffer opened = {NULL, 0, 0};
    CtaiBuffer bad_out = {NULL, 0, 0};
    CtaiHeaderInfo info = {0};

    const char *msg = "Classified payload protected by CTAI-Sovereign-Max-Frodo (0x0102)";
    const char *aad = "vault:record-001";
    const char *bad_aad = "vault:tampered";

    const CtaiPolicy pol_ste = {CTAI_POLICY_PRODUCTION_V1_SOVEREIGN, 1u, 1u, {0, 0, 0}};
    const CtaiPolicy pol_anon = {CTAI_POLICY_PRODUCTION_V1_SOVEREIGN, 1u, 0u, {0, 0, 0}};

    if (!expect_status("kem_keygen(0x0102)",
                       ctai_kem_keygen(CTAI_SUITE_DEFAULT, 1u, recip_sk, &recip_ek),
                       CTAI_OK)) {
        goto cleanup;
    }
    if (!expect_status("sig_keygen(0x0102)",
                       ctai_sig_keygen(CTAI_SUITE_DEFAULT, 1u, sender_sk, &sender_vk),
                       CTAI_OK)) {
        goto cleanup;
    }

    if (!expect_status("ctai_seal(StE)",
                       ctai_seal(CTAI_SUITE_DEFAULT,
                                 &pol_ste,
                                 recip_ek.ptr,
                                 recip_ek.len,
                                 sender_sk,
                                 1u,
                                 (const uint8_t *)msg,
                                 strlen(msg),
                                 (const uint8_t *)aad,
                                 strlen(aad),
                                 &env_ste),
                       CTAI_OK)) {
        goto cleanup;
    }

    if (!expect_status("ctai_inspect_header(0x01)",
                       ctai_inspect_header(env_ste.ptr, env_ste.len, &info),
                       CTAI_OK)) {
        goto cleanup;
    }
    if (info.suite_id != CTAI_SUITE_SOVEREIGN_MAX_FRODO ||
        info.envelope_type != CTAI_ENV_SINGLE_RECIP ||
        info.flags != CTAI_FLAG_ATTACHED_SIG ||
        info.key_epoch != 1u) {
        fprintf(stderr, "[FAIL] unexpected SingleRecip header metadata\n");
        goto cleanup;
    }

    if (!expect_status("ctai_open(StE)",
                       ctai_open(CTAI_SUITE_DEFAULT,
                                 &pol_ste,
                                 recip_sk,
                                 1u,
                                 sender_vk.ptr,
                                 sender_vk.len,
                                 env_ste.ptr,
                                 env_ste.len,
                                 (const uint8_t *)aad,
                                 strlen(aad),
                                 &opened),
                       CTAI_OK)) {
        goto cleanup;
    }
    if (!expect_bytes_eq("SingleRecip StE roundtrip", opened.ptr, opened.len, msg)) {
        goto cleanup;
    }

    /* Tampered AAD must fail with CTAI_ERR_AUTHENTICATION_FAILED */
    if (!expect_status("ctai_open(tampered AAD)",
                       ctai_open(CTAI_SUITE_DEFAULT,
                                 &pol_ste,
                                 recip_sk,
                                 1u,
                                 sender_vk.ptr,
                                 sender_vk.len,
                                 env_ste.ptr,
                                 env_ste.len,
                                 (const uint8_t *)bad_aad,
                                 strlen(bad_aad),
                                 &bad_out),
                       CTAI_ERR_AUTHENTICATION_FAILED)) {
        goto cleanup;
    }
    ctai_buffer_free(&bad_out);

    /* Unsigned envelope rejected under require_sender_signature == 1 */
    if (!expect_status("ctai_seal(unsigned)",
                       ctai_seal(CTAI_SUITE_DEFAULT,
                                 &pol_anon,
                                 recip_ek.ptr,
                                 recip_ek.len,
                                 NULL,
                                 0u,
                                 (const uint8_t *)msg,
                                 strlen(msg),
                                 (const uint8_t *)aad,
                                 strlen(aad),
                                 &env_anon),
                       CTAI_OK)) {
        goto cleanup;
    }
    if (!expect_status("ctai_open(unsigned downgrade rejected)",
                       ctai_open(CTAI_SUITE_DEFAULT,
                                 &pol_ste,
                                 recip_sk,
                                 1u,
                                 sender_vk.ptr,
                                 sender_vk.len,
                                 env_anon.ptr,
                                 env_anon.len,
                                 (const uint8_t *)aad,
                                 strlen(aad),
                                 &bad_out),
                       CTAI_ERR_POLICY_VIOLATION)) {
        goto cleanup;
    }

    printf("[OK] 1. SingleRecip StE (0x0102): seal/open/inspect + AAD tamper + downgrade rejection\n");
    ok = 1;

cleanup:
    ctai_buffer_free(&bad_out);
    ctai_buffer_free(&opened);
    ctai_buffer_free(&env_anon);
    ctai_buffer_free(&env_ste);
    ctai_buffer_free(&sender_vk);
    ctai_buffer_free(&recip_ek);
    secure_wipe(sender_sk, sizeof(sender_sk));
    secure_wipe(recip_sk, sizeof(recip_sk));
    return ok;
}

/* 2. 0x02 Multi-Recipient Anonymous broadcast (3 recipients + Eve rejected) */
static int demo_multi_recipient_anonymous(void) {
    int ok = 0;
    uint8_t alice_sk[CTAI_SEED_BYTES] = {0};
    uint8_t bob_sk[CTAI_SEED_BYTES] = {0};
    uint8_t carol_sk[CTAI_SEED_BYTES] = {0};
    uint8_t eve_sk[CTAI_SEED_BYTES] = {0};
    uint8_t sender_sk[CTAI_SEED_BYTES] = {0};

    CtaiBuffer alice_ek = {NULL, 0, 0};
    CtaiBuffer bob_ek = {NULL, 0, 0};
    CtaiBuffer carol_ek = {NULL, 0, 0};
    CtaiBuffer eve_ek = {NULL, 0, 0};
    CtaiBuffer sender_vk = {NULL, 0, 0};
    CtaiBuffer env = {NULL, 0, 0};
    CtaiBuffer pt_alice = {NULL, 0, 0};
    CtaiBuffer pt_bob = {NULL, 0, 0};
    CtaiBuffer pt_carol = {NULL, 0, 0};
    CtaiBuffer pt_eve = {NULL, 0, 0};

    const CtaiPolicy pol = {CTAI_POLICY_PRODUCTION_V1_SOVEREIGN, 1u, 1u, {0, 0, 0}};
    const char *msg = "Anonymous multi-recipient quorum directive";
    const char *aad = "broadcast:quorum-3";

    if (!expect_status("alice keygen", ctai_kem_keygen(CTAI_SUITE_DEFAULT, 2u, alice_sk, &alice_ek), CTAI_OK) ||
        !expect_status("bob keygen", ctai_kem_keygen(CTAI_SUITE_DEFAULT, 2u, bob_sk, &bob_ek), CTAI_OK) ||
        !expect_status("carol keygen", ctai_kem_keygen(CTAI_SUITE_DEFAULT, 2u, carol_sk, &carol_ek), CTAI_OK) ||
        !expect_status("eve keygen", ctai_kem_keygen(CTAI_SUITE_DEFAULT, 2u, eve_sk, &eve_ek), CTAI_OK) ||
        !expect_status("sender sig keygen", ctai_sig_keygen(CTAI_SUITE_DEFAULT, 2u, sender_sk, &sender_vk), CTAI_OK)) {
        goto cleanup;
    }

    const CtaiByteSlice recipients[3] = {
        {alice_ek.ptr, alice_ek.len},
        {bob_ek.ptr, bob_ek.len},
        {carol_ek.ptr, carol_ek.len},
    };

    if (!expect_status("ctai_multi_seal(Anonymous)",
                       ctai_multi_seal(CTAI_SUITE_DEFAULT,
                                       &pol,
                                       recipients,
                                       3u,
                                       CTAI_RECIPIENT_ANONYMOUS,
                                       sender_sk,
                                       2u,
                                       (const uint8_t *)msg,
                                       strlen(msg),
                                       (const uint8_t *)aad,
                                       strlen(aad),
                                       &env),
                       CTAI_OK)) {
        goto cleanup;
    }

    if (!expect_status("ctai_multi_open(Alice)",
                       ctai_multi_open(CTAI_SUITE_DEFAULT, &pol, alice_sk, 2u,
                                       sender_vk.ptr, sender_vk.len, env.ptr, env.len,
                                       (const uint8_t *)aad, strlen(aad), &pt_alice),
                       CTAI_OK) ||
        !expect_bytes_eq("Alice plaintext", pt_alice.ptr, pt_alice.len, msg)) {
        goto cleanup;
    }

    if (!expect_status("ctai_multi_open(Bob)",
                       ctai_multi_open(CTAI_SUITE_DEFAULT, &pol, bob_sk, 2u,
                                       sender_vk.ptr, sender_vk.len, env.ptr, env.len,
                                       (const uint8_t *)aad, strlen(aad), &pt_bob),
                       CTAI_OK) ||
        !expect_bytes_eq("Bob plaintext", pt_bob.ptr, pt_bob.len, msg)) {
        goto cleanup;
    }

    if (!expect_status("ctai_multi_open(Carol)",
                       ctai_multi_open(CTAI_SUITE_DEFAULT, &pol, carol_sk, 2u,
                                       sender_vk.ptr, sender_vk.len, env.ptr, env.len,
                                       (const uint8_t *)aad, strlen(aad), &pt_carol),
                       CTAI_OK) ||
        !expect_bytes_eq("Carol plaintext", pt_carol.ptr, pt_carol.len, msg)) {
        goto cleanup;
    }

    if (!expect_status("ctai_multi_open(Eve outsider rejected)",
                       ctai_multi_open(CTAI_SUITE_DEFAULT, &pol, eve_sk, 2u,
                                       sender_vk.ptr, sender_vk.len, env.ptr, env.len,
                                       (const uint8_t *)aad, strlen(aad), &pt_eve),
                       CTAI_ERR_AUTHENTICATION_FAILED)) {
        goto cleanup;
    }

    printf("[OK] 2. MultiRecip Anonymous (0x02): Alice/Bob/Carol opened; outsider Eve rejected\n");
    ok = 1;

cleanup:
    ctai_buffer_free(&pt_eve);
    ctai_buffer_free(&pt_carol);
    ctai_buffer_free(&pt_bob);
    ctai_buffer_free(&pt_alice);
    ctai_buffer_free(&env);
    ctai_buffer_free(&sender_vk);
    ctai_buffer_free(&eve_ek);
    ctai_buffer_free(&carol_ek);
    ctai_buffer_free(&bob_ek);
    ctai_buffer_free(&alice_ek);
    secure_wipe(sender_sk, sizeof(sender_sk));
    secure_wipe(eve_sk, sizeof(eve_sk));
    secure_wipe(carol_sk, sizeof(carol_sk));
    secure_wipe(bob_sk, sizeof(bob_sk));
    secure_wipe(alice_sk, sizeof(alice_sk));
    return ok;
}

/* 3. 0x03 Detached signature (`ctai_sign(..., detached=1)` + `ctai_verify`) */
static int demo_detached_signature(void) {
    int ok = 0;
    uint8_t signer_sk[CTAI_SEED_BYTES] = {0};
    CtaiBuffer signer_vk = {NULL, 0, 0};
    CtaiBuffer sig_env = {NULL, 0, 0};
    CtaiHeaderInfo info = {0};

    const CtaiPolicy pol = {CTAI_POLICY_PRODUCTION_V1_COMPACT, 1u, 0u, {0, 0, 0}};
    const char *artifact = "ctqc-0.2.0-alpha.1-release.tar.zst";
    const char *tampered = "ctqc-0.2.0-alpha.1-release.tar.bad";
    const char *aad = "channel:stable";

    if (!expect_status("sig_keygen(0x0201)",
                       ctai_sig_keygen(CTAI_SUITE_INTEROP_XWING, 3u, signer_sk, &signer_vk),
                       CTAI_OK)) {
        goto cleanup;
    }
    if (!expect_status("ctai_sign(detached=1)",
                       ctai_sign(CTAI_SUITE_INTEROP_XWING,
                                 &pol,
                                 signer_sk,
                                 3u,
                                 (const uint8_t *)artifact,
                                 strlen(artifact),
                                 (const uint8_t *)aad,
                                 strlen(aad),
                                 1u,
                                 &sig_env),
                       CTAI_OK)) {
        goto cleanup;
    }

    if (!expect_status("ctai_inspect_header(0x03 detached)",
                       ctai_inspect_header(sig_env.ptr, sig_env.len, &info),
                       CTAI_OK)) {
        goto cleanup;
    }
    if (info.envelope_type != CTAI_ENV_SIGNED || (info.flags & CTAI_FLAG_DETACHED_SIG) == 0u) {
        fprintf(stderr, "[FAIL] unexpected detached signature header flags=0x%04x\n", info.flags);
        goto cleanup;
    }

    if (!expect_status("ctai_verify(detached valid)",
                       ctai_verify(CTAI_SUITE_INTEROP_XWING,
                                   &pol,
                                   signer_vk.ptr,
                                   signer_vk.len,
                                   sig_env.ptr,
                                   sig_env.len,
                                   (const uint8_t *)artifact,
                                   strlen(artifact),
                                   (const uint8_t *)aad,
                                   strlen(aad),
                                   NULL),
                       CTAI_OK)) {
        goto cleanup;
    }

    if (!expect_status("ctai_verify(detached tampered)",
                       ctai_verify(CTAI_SUITE_INTEROP_XWING,
                                   &pol,
                                   signer_vk.ptr,
                                   signer_vk.len,
                                   sig_env.ptr,
                                   sig_env.len,
                                   (const uint8_t *)tampered,
                                   strlen(tampered),
                                   (const uint8_t *)aad,
                                   strlen(aad),
                                   NULL),
                       CTAI_ERR_AUTHENTICATION_FAILED)) {
        goto cleanup;
    }

    printf("[OK] 3. Detached signature (0x03, RFC 10073 X-Wing profile): verified + tamper rejected\n");
    ok = 1;

cleanup:
    ctai_buffer_free(&sig_env);
    ctai_buffer_free(&signer_vk);
    secure_wipe(signer_sk, sizeof(signer_sk));
    return ok;
}

/* 4. 0x04 Streaming (`StreamSealer` -> 3 chunks -> `finish()`, plus premature `finish()`) */
static int demo_streaming(void) {
    int ok = 0;
    uint8_t recip_sk[CTAI_SEED_BYTES] = {0};
    CtaiBuffer recip_ek = {NULL, 0, 0};
    CtaiStreamSealer *sealer = NULL;
    CtaiStreamOpener *opener = NULL;
    CtaiStreamOpener *trunc_opener = NULL;
    CtaiBuffer c0 = {NULL, 0, 0};
    CtaiBuffer c1 = {NULL, 0, 0};
    CtaiBuffer c2 = {NULL, 0, 0};
    CtaiBuffer p0 = {NULL, 0, 0};
    CtaiBuffer p1 = {NULL, 0, 0};
    CtaiBuffer p2 = {NULL, 0, 0};
    CtaiBuffer tp0 = {NULL, 0, 0};

    const CtaiPolicy pol = {CTAI_POLICY_PRODUCTION_V1_SOVEREIGN, 1u, 0u, {0, 0, 0}};
    const char *aad = "stream:backup-2026";
    const char *s0 = "chunk-0:";
    const char *s1 = "chunk-1:";
    const char *s2 = "chunk-2-final";

    if (!expect_status("stream kem_keygen",
                       ctai_kem_keygen(CTAI_SUITE_DEFAULT, 4u, recip_sk, &recip_ek),
                       CTAI_OK)) {
        goto cleanup;
    }

    if (!expect_status("ctai_stream_sealer_new",
                       ctai_stream_sealer_new(CTAI_SUITE_DEFAULT,
                                              &pol,
                                              recip_ek.ptr,
                                              recip_ek.len,
                                              (const uint8_t *)aad,
                                              strlen(aad),
                                              &sealer),
                       CTAI_OK)) {
        goto cleanup;
    }

    if (!expect_status("seal chunk 0", ctai_stream_sealer_seal_chunk(sealer, (const uint8_t *)s0, strlen(s0), 0u, &c0), CTAI_OK) ||
        !expect_status("seal chunk 1", ctai_stream_sealer_seal_chunk(sealer, (const uint8_t *)s1, strlen(s1), 0u, &c1), CTAI_OK) ||
        !expect_status("seal chunk 2", ctai_stream_sealer_seal_chunk(sealer, (const uint8_t *)s2, strlen(s2), 1u, &c2), CTAI_OK)) {
        goto cleanup;
    }

    if (!expect_status("ctai_stream_opener_new",
                       ctai_stream_opener_new(CTAI_SUITE_DEFAULT,
                                              &pol,
                                              recip_sk,
                                              4u,
                                              (const uint8_t *)aad,
                                              strlen(aad),
                                              &opener),
                       CTAI_OK)) {
        goto cleanup;
    }

    if (!expect_status("open chunk 0", ctai_stream_opener_open_chunk(opener, c0.ptr, c0.len, &p0), CTAI_OK) ||
        !expect_status("open chunk 1", ctai_stream_opener_open_chunk(opener, c1.ptr, c1.len, &p1), CTAI_OK) ||
        !expect_status("open chunk 2", ctai_stream_opener_open_chunk(opener, c2.ptr, c2.len, &p2), CTAI_OK) ||
        !expect_bytes_eq("chunk 0 plaintext", p0.ptr, p0.len, s0) ||
        !expect_bytes_eq("chunk 1 plaintext", p1.ptr, p1.len, s1) ||
        !expect_bytes_eq("chunk 2 plaintext", p2.ptr, p2.len, s2)) {
        goto cleanup;
    }

    if (!expect_status("ctai_stream_opener_finish", ctai_stream_opener_finish(opener), CTAI_OK)) {
        goto cleanup;
    }

    /* Premature finish() before is_final chunk must fail with CTAI_ERR_STREAM_STATE_VIOLATION */
    if (!expect_status("ctai_stream_opener_new(truncated)",
                       ctai_stream_opener_new(CTAI_SUITE_DEFAULT,
                                              &pol,
                                              recip_sk,
                                              4u,
                                              (const uint8_t *)aad,
                                              strlen(aad),
                                              &trunc_opener),
                       CTAI_OK)) {
        goto cleanup;
    }
    if (!expect_status("open chunk 0 (truncated)",
                       ctai_stream_opener_open_chunk(trunc_opener, c0.ptr, c0.len, &tp0),
                       CTAI_OK)) {
        goto cleanup;
    }
    if (!expect_status("premature ctai_stream_opener_finish",
                       ctai_stream_opener_finish(trunc_opener),
                       CTAI_ERR_STREAM_STATE_VIOLATION)) {
        goto cleanup;
    }

    printf("[OK] 4. Streaming (0x04): 3 chunks + finish() + premature finish() state violation\n");
    ok = 1;

cleanup:
    ctai_buffer_free(&tp0);
    ctai_buffer_free(&p2);
    ctai_buffer_free(&p1);
    ctai_buffer_free(&p0);
    ctai_buffer_free(&c2);
    ctai_buffer_free(&c1);
    ctai_buffer_free(&c0);
    ctai_stream_opener_free(trunc_opener);
    ctai_stream_opener_free(opener);
    ctai_stream_sealer_free(sealer);
    ctai_buffer_free(&recip_ek);
    secure_wipe(recip_sk, sizeof(recip_sk));
    return ok;
}

/* 5. 0x0301 CNSA 2.0 rejected by default policy, accepted with opt-in */
static int demo_cnsa2_opt_in(void) {
    int ok = 0;
    uint8_t cnsa_sk[CTAI_SEED_BYTES] = {0};
    CtaiBuffer cnsa_ek = {NULL, 0, 0};
    CtaiBuffer env = {NULL, 0, 0};
    CtaiBuffer rejected_env = {NULL, 0, 0};
    CtaiBuffer opened = {NULL, 0, 0};
    CtaiBuffer rejected_pt = {NULL, 0, 0};

    const CtaiPolicy default_pol = {CTAI_POLICY_PRODUCTION_V1_SOVEREIGN, 1u, 0u, {0, 0, 0}};
    const CtaiPolicy cnsa_pol = {CTAI_POLICY_CNSA2_STRICT_OPT_IN, 1u, 0u, {0, 0, 0}};
    const char *msg = "DoD/NSS CNSA-2.0-Strict (0x0301) opt-in payload";
    const char *aad = "compliance:cnsa2";

    if (!expect_status("kem_keygen(0x0301)",
                       ctai_kem_keygen(CTAI_SUITE_CNSA2_STRICT, 1u, cnsa_sk, &cnsa_ek),
                       CTAI_OK)) {
        goto cleanup;
    }

    if (!expect_status("0x0301 rejected by default policy on seal",
                       ctai_seal(CTAI_SUITE_CNSA2_STRICT,
                                 &default_pol,
                                 cnsa_ek.ptr,
                                 cnsa_ek.len,
                                 NULL,
                                 0u,
                                 (const uint8_t *)msg,
                                 strlen(msg),
                                 (const uint8_t *)aad,
                                 strlen(aad),
                                 &rejected_env),
                       CTAI_ERR_POLICY_VIOLATION)) {
        goto cleanup;
    }

    if (!expect_status("0x0301 accepted with CTAI_POLICY_CNSA2_STRICT_OPT_IN",
                       ctai_seal(CTAI_SUITE_CNSA2_STRICT,
                                 &cnsa_pol,
                                 cnsa_ek.ptr,
                                 cnsa_ek.len,
                                 NULL,
                                 0u,
                                 (const uint8_t *)msg,
                                 strlen(msg),
                                 (const uint8_t *)aad,
                                 strlen(aad),
                                 &env),
                       CTAI_OK)) {
        goto cleanup;
    }

    if (!expect_status("0x0301 rejected by default policy on open",
                       ctai_open(CTAI_SUITE_CNSA2_STRICT,
                                 &default_pol,
                                 cnsa_sk,
                                 1u,
                                 NULL,
                                 0u,
                                 env.ptr,
                                 env.len,
                                 (const uint8_t *)aad,
                                 strlen(aad),
                                 &rejected_pt),
                       CTAI_ERR_POLICY_VIOLATION)) {
        goto cleanup;
    }

    if (!expect_status("0x0301 open with opt-in policy",
                       ctai_open(CTAI_SUITE_CNSA2_STRICT,
                                 &cnsa_pol,
                                 cnsa_sk,
                                 1u,
                                 NULL,
                                 0u,
                                 env.ptr,
                                 env.len,
                                 (const uint8_t *)aad,
                                 strlen(aad),
                                 &opened),
                       CTAI_OK) ||
        !expect_bytes_eq("CNSA2 plaintext", opened.ptr, opened.len, msg)) {
        goto cleanup;
    }

    printf("[OK] 5. CNSA 2.0 (0x0301): rejected under default policy, accepted under opt-in\n");
    ok = 1;

cleanup:
    ctai_buffer_free(&rejected_pt);
    ctai_buffer_free(&opened);
    ctai_buffer_free(&rejected_env);
    ctai_buffer_free(&env);
    ctai_buffer_free(&cnsa_ek);
    secure_wipe(cnsa_sk, sizeof(cnsa_sk));
    return ok;
}

/* 6. 0x05 SessionChannel (0x0114 cached Matrix A): 1-RTT + Key Phase + PQ PCS rekey */
static int demo_session_channel(void) {
    int ok = 0;
    uint8_t resp_sk[CTAI_SEED_BYTES] = {0};
    CtaiBuffer resp_ek = {NULL, 0, 0};
    CtaiExpandedKemKey *resp_dk = NULL;
    CtaiSessionPending *pending = NULL;
    CtaiBuffer client_hello = {NULL, 0, 0};
    CtaiSessionChannel *resp_ch = NULL;
    CtaiBuffer server_hello = {NULL, 0, 0};
    CtaiSessionChannel *init_ch = NULL;
    CtaiSessionPendingRekey *pending_rekey = NULL;
    CtaiBuffer rekey_wire = {NULL, 0, 0};
    uint8_t frame_buf[256] = {0};
    uint8_t pt_buf[128] = {0};

    const CtaiPolicy pol = {CTAI_POLICY_SOVEREIGN_STREAM_HFT, 1u, 0u, {0, 0, 0}};
    const char *aad = "session:hft-aegis-v1";
    const char *msg = "order-book-tick-42";
    const char *reply = "ack-tick-42";
    const char *post_rekey_msg = "post-pcs-rekey-frame";
    size_t wire_len = 0u;
    size_t probed = 0u;
    size_t written = 0u;
    size_t opened_len = 0u;
    uint16_t suite_out = 0u;
    uint32_t rekey_epoch = 0u;
    uint64_t tx_gen = 0u;
    uint64_t rx_gen = 0u;
    uint64_t i = 0u;

    if (!expect_status("session kem_keygen(0x0114)",
                       ctai_kem_keygen(CTAI_SUITE_SOVEREIGN_STREAM_AEGIS, 1u, resp_sk, &resp_ek),
                       CTAI_OK) ||
        !expect_status("session expand_cached_matrix_a(0x0114)",
                       ctai_kem_key_expand_cached_matrix_a(CTAI_SUITE_SOVEREIGN_STREAM_AEGIS,
                                                           resp_sk,
                                                           1u,
                                                           &resp_dk),
                       CTAI_OK)) {
        goto cleanup;
    }

    if (!expect_status("ctai_session_initiate",
                       ctai_session_initiate(CTAI_SUITE_SOVEREIGN_STREAM_AEGIS,
                                             &pol,
                                             resp_ek.ptr,
                                             resp_ek.len,
                                             (const uint8_t *)aad,
                                             strlen(aad),
                                             &pending,
                                             &client_hello),
                       CTAI_OK) ||
        !expect_status("ctai_session_accept_expanded",
                       ctai_session_accept_expanded(CTAI_SUITE_SOVEREIGN_STREAM_AEGIS,
                                                    &pol,
                                                    resp_dk,
                                                    client_hello.ptr,
                                                    client_hello.len,
                                                    (const uint8_t *)aad,
                                                    strlen(aad),
                                                    &resp_ch,
                                                    &server_hello),
                       CTAI_OK) ||
        !expect_status("ctai_session_finish_initiator",
                       ctai_session_finish_initiator(pending,
                                                     server_hello.ptr,
                                                     server_hello.len,
                                                     &init_ch),
                       CTAI_OK)) {
        goto cleanup;
    }

    if (!expect_status("ctai_session_set_key_phase_limit(64)",
                       ctai_session_set_key_phase_limit(init_ch, CTAI_SESSION_KEY_PHASE_MIN),
                       CTAI_OK) ||
        !expect_status("ctai_session_frame_wire_len",
                       ctai_session_frame_wire_len(init_ch, strlen(msg), &wire_len),
                       CTAI_OK)) {
        goto cleanup;
    }
    if (wire_len > sizeof(frame_buf)) {
        fprintf(stderr, "[FAIL] unexpected frame wire_len\n");
        goto cleanup;
    }

    /* Probe required wire length with (NULL, 0) */
    if (!expect_status("ctai_session_seal_frame_into probe",
                       ctai_session_seal_frame_into(init_ch,
                                                    (const uint8_t *)msg,
                                                    strlen(msg),
                                                    NULL,
                                                    0u,
                                                    &probed),
                       CTAI_ERR_BUFFER_TOO_SMALL) ||
        probed != wire_len) {
        fprintf(stderr, "[FAIL] session seal probe mismatch\n");
        goto cleanup;
    }

    /* Send 65 frames to trigger symmetric Key Phase rotation 0 -> 1 */
    for (i = 0u; i <= CTAI_SESSION_KEY_PHASE_MIN; ++i) {
        if (!expect_status("ctai_session_seal_frame_into",
                           ctai_session_seal_frame_into(init_ch,
                                                        (const uint8_t *)msg,
                                                        strlen(msg),
                                                        frame_buf,
                                                        sizeof(frame_buf),
                                                        &written),
                           CTAI_OK) ||
            !expect_status("ctai_session_open_frame_into",
                           ctai_session_open_frame_into(resp_ch,
                                                        frame_buf,
                                                        written,
                                                        pt_buf,
                                                        sizeof(pt_buf),
                                                        &opened_len),
                           CTAI_OK) ||
            !expect_bytes_eq("session frame roundtrip", pt_buf, opened_len, msg)) {
            goto cleanup;
        }
    }

    /* Verify bidirectional responder -> initiator frame */
    if (!expect_status("ctai_session_seal_frame_into (s2c)",
                       ctai_session_seal_frame_into(resp_ch,
                                                    (const uint8_t *)reply,
                                                    strlen(reply),
                                                    frame_buf,
                                                    sizeof(frame_buf),
                                                    &written),
                       CTAI_OK) ||
        !expect_status("ctai_session_open_frame_into (s2c)",
                       ctai_session_open_frame_into(init_ch,
                                                    frame_buf,
                                                    written,
                                                    pt_buf,
                                                    sizeof(pt_buf),
                                                    &opened_len),
                       CTAI_OK) ||
        !expect_bytes_eq("session s2c roundtrip", pt_buf, opened_len, reply)) {
        goto cleanup;
    }

    if (!expect_status("ctai_session_info (init)",
                       ctai_session_info(init_ch, &suite_out, &rekey_epoch, &tx_gen, NULL),
                       CTAI_OK) ||
        !expect_status("ctai_session_info (resp)",
                       ctai_session_info(resp_ch, NULL, NULL, NULL, &rx_gen),
                       CTAI_OK)) {
        goto cleanup;
    }
    if (suite_out != CTAI_SUITE_SOVEREIGN_STREAM_AEGIS ||
        rekey_epoch != 0u ||
        tx_gen != 1u ||
        rx_gen != 1u) {
        fprintf(stderr, "[FAIL] unexpected session info after key-phase rotation\n");
        goto cleanup;
    }

    /* Async Triple-Hedge PQ PCS rekey */
    if (!expect_status("ctai_session_initiate_pq_rekey",
                       ctai_session_initiate_pq_rekey(init_ch,
                                                      &pol,
                                                      resp_ek.ptr,
                                                      resp_ek.len,
                                                      &pending_rekey,
                                                      &rekey_wire),
                       CTAI_OK) ||
        !expect_status("ctai_session_apply_pq_rekey_expanded",
                       ctai_session_apply_pq_rekey_expanded(resp_ch,
                                                            &pol,
                                                            resp_dk,
                                                            rekey_wire.ptr,
                                                            rekey_wire.len),
                       CTAI_OK) ||
        !expect_status("ctai_session_activate_pq_rekey",
                       ctai_session_activate_pq_rekey(init_ch, pending_rekey),
                       CTAI_OK)) {
        goto cleanup;
    }

    if (!expect_status("ctai_session_info (post-rekey)",
                       ctai_session_info(init_ch, NULL, &rekey_epoch, NULL, NULL),
                       CTAI_OK) ||
        rekey_epoch != 1u) {
        fprintf(stderr, "[FAIL] expected pq_rekey_epoch == 1\n");
        goto cleanup;
    }

    if (!expect_status("seal post-rekey frame",
                       ctai_session_seal_frame_into(init_ch,
                                                    (const uint8_t *)post_rekey_msg,
                                                    strlen(post_rekey_msg),
                                                    frame_buf,
                                                    sizeof(frame_buf),
                                                    &written),
                       CTAI_OK) ||
        !expect_status("open post-rekey frame",
                       ctai_session_open_frame_into(resp_ch,
                                                    frame_buf,
                                                    written,
                                                    pt_buf,
                                                    sizeof(pt_buf),
                                                    &opened_len),
                       CTAI_OK) ||
        !expect_bytes_eq("post-rekey frame", pt_buf, opened_len, post_rekey_msg)) {
        goto cleanup;
    }

    printf("[OK] 6. SessionChannel (0x05, 0x0114 cached Matrix A): 1-RTT + Key Phase + PQ PCS rekey\n");
    ok = 1;

cleanup:
    ctai_buffer_free(&rekey_wire);
    ctai_session_pending_rekey_free(pending_rekey);
    ctai_session_channel_free(init_ch);
    ctai_session_channel_free(resp_ch);
    ctai_buffer_free(&server_hello);
    ctai_buffer_free(&client_hello);
    ctai_session_pending_free(pending);
    ctai_kem_key_free(resp_dk);
    ctai_buffer_free(&resp_ek);
    secure_wipe(resp_sk, sizeof(resp_sk));
    return ok;
}

/* 7. 0x07 MerkleBatchSigned (0x0102): batch sign + header verify + per-item proofs */
static int demo_merkle_batch_signed(void) {
    int ok = 0;
    uint8_t signer_sk[CTAI_SEED_BYTES] = {0};
    CtaiBuffer signer_vk = {NULL, 0, 0};
    CtaiPreparedSigKey *prep_sig = NULL;
    CtaiMerkleBatch *batch = NULL;
    CtaiBuffer header = {NULL, 0, 0};
    CtaiMerkleVerifiedRoot *verified_root = NULL;
    CtaiBuffer proof = {NULL, 0, 0};
    CtaiHeaderInfo info = {0};
    size_t leaf_count = 0u;
    size_t idx = 0u;

    /* 0x07 MerkleBatchSigned is outside ctqc.prod.v1 and uses CTAI_POLICY_SOVEREIGN_MAX. */
    const CtaiPolicy pol = {CTAI_POLICY_SOVEREIGN_MAX, 1u, 0u, {0, 0, 0}};
    const char *aad = "audit-log:batch-2026-001";
    const char *tampered = "tx-tampered-payload";
    const char *items[5] = {
        "tx-001:transfer:100",
        "tx-002:mint:250",
        "tx-003:settle:75",
        "tx-004:audit:checkpoint",
        "tx-005:close:epoch"
    };
    CtaiByteSlice leaves[5];

    for (idx = 0u; idx < 5u; ++idx) {
        leaves[idx].ptr = (const uint8_t *)items[idx];
        leaves[idx].len = strlen(items[idx]);
    }

    if (!expect_status("merkle sig_keygen(0x0102)",
                       ctai_sig_keygen(CTAI_SUITE_DEFAULT, 2u, signer_sk, &signer_vk),
                       CTAI_OK) ||
        !expect_status("merkle sig_key_prepare(0x0102)",
                       ctai_sig_key_prepare(CTAI_SUITE_DEFAULT, signer_sk, 2u, &prep_sig),
                       CTAI_OK) ||
        !expect_status("ctai_merkle_sign_batch_prepared",
                       ctai_merkle_sign_batch_prepared(CTAI_SUITE_DEFAULT,
                                                       &pol,
                                                       prep_sig,
                                                       leaves,
                                                       5u,
                                                       (const uint8_t *)aad,
                                                       strlen(aad),
                                                       &batch),
                       CTAI_OK)) {
        goto cleanup;
    }

    if (!expect_status("ctai_merkle_batch_leaf_count",
                       ctai_merkle_batch_leaf_count(batch, &leaf_count),
                       CTAI_OK) ||
        leaf_count != 5u) {
        fprintf(stderr, "[FAIL] unexpected Merkle leaf count\n");
        goto cleanup;
    }

    if (!expect_status("ctai_merkle_batch_header",
                       ctai_merkle_batch_header(batch, &header),
                       CTAI_OK) ||
        !expect_status("ctai_inspect_header(0x07)",
                       ctai_inspect_header(header.ptr, header.len, &info),
                       CTAI_OK)) {
        goto cleanup;
    }
    if (info.suite_id != CTAI_SUITE_DEFAULT ||
        info.envelope_type != CTAI_ENV_MERKLE_BATCH_SIGNED ||
        info.key_epoch != 2u) {
        fprintf(stderr, "[FAIL] unexpected MerkleBatchSigned header metadata\n");
        goto cleanup;
    }

    if (!expect_status("ctai_merkle_verify_header",
                       ctai_merkle_verify_header(CTAI_SUITE_DEFAULT,
                                                 &pol,
                                                 signer_vk.ptr,
                                                 signer_vk.len,
                                                 header.ptr,
                                                 header.len,
                                                 (const uint8_t *)aad,
                                                 strlen(aad),
                                                 &verified_root),
                       CTAI_OK)) {
        goto cleanup;
    }

    for (idx = 0u; idx < 5u; ++idx) {
        ctai_buffer_free(&proof);
        if (!expect_status("ctai_merkle_batch_extract_proof",
                           ctai_merkle_batch_extract_proof(batch, idx, &proof),
                           CTAI_OK) ||
            !expect_status("ctai_merkle_verify_item_proof",
                           ctai_merkle_verify_item_proof(verified_root,
                                                         leaves[idx].ptr,
                                                         leaves[idx].len,
                                                         proof.ptr,
                                                         proof.len),
                           CTAI_OK)) {
            goto cleanup;
        }
    }

    /* Tampered leaf must fail with CTAI_ERR_AUTHENTICATION_FAILED */
    if (!expect_status("ctai_merkle_verify_item_proof (tampered leaf)",
                       ctai_merkle_verify_item_proof(verified_root,
                                                     (const uint8_t *)tampered,
                                                     strlen(tampered),
                                                     proof.ptr,
                                                     proof.len),
                       CTAI_ERR_AUTHENTICATION_FAILED)) {
        goto cleanup;
    }

    printf("[OK] 7. MerkleBatchSigned (0x07, 0x0102): 5-leaf batch + header + proofs + tamper rejected\n");
    ok = 1;

cleanup:
    ctai_buffer_free(&proof);
    ctai_merkle_verified_root_free(verified_root);
    ctai_buffer_free(&header);
    ctai_merkle_batch_free(batch);
    ctai_sig_key_free(prep_sig);
    ctai_buffer_free(&signer_vk);
    secure_wipe(signer_sk, sizeof(signer_sk));
    return ok;
}

int main(void) {
    printf("CTQC C FFI Quickstart (library v%s)\n", ctai_version());
    if (!demo_single_recipient_ste() ||
        !demo_multi_recipient_anonymous() ||
        !demo_detached_signature() ||
        !demo_streaming() ||
        !demo_cnsa2_opt_in() ||
        !demo_session_channel() ||
        !demo_merkle_batch_signed()) {
        return EXIT_FAILURE;
    }
    printf("All 7 CTQC C FFI demos passed cleanly.\n");
    return EXIT_SUCCESS;
}
