/**
 * @file ctai.h
 * @brief Stable C99/C++17 Foreign Function Interface for CTQC (0.2.0-alpha.1).
 *
 * Anti-monoculture post-quantum encryption in pure, memory-safe Rust —
 * built with love in Kingston, Jamaica by CrimsontideAI Limited.
 *
 * Dual-licensed under Apache-2.0 OR MIT.
 *
 * Memory & Zeroization Contract:
 *   - Every function returning heap-allocated bytes fills a `CtaiBuffer`
 *     (`ptr`, `len`, `cap`). Callers MUST release every non-empty buffer via
 *     `ctai_buffer_free(&buf)`, which cryptographically zeroizes `[0..cap]`
 *     before deallocating.
 *   - Required key pointers (`recipient_ek`, `sender_vk`, `recipient_eks` and
 *     each `CtaiByteSlice.ptr` inside `recipient_eks`, as well as 64-byte
 *     `*_sk_seed` / `out_sk_seed` pointers) MUST be non-`NULL`; passing `NULL`
 *     (even with `len == 0`) returns `CTAI_ERR_NULL_POINTER` (`-9`).
 *   - Passing `(NULL, 0)` for data/payload slice arguments (`plaintext`, `aad`,
 *     `message`, `envelope`, `chunk`) is valid and treated as `&[]`.
 *     Passing `(NULL, >0)` returns `CTAI_ERR_NULL_POINTER`.
 *   - For `*_opt` slice parameters (`expected_sender_vk_opt`,
 *     `detached_msg_opt`): `(NULL, 0)` means `None` / absent, whereas
 *     `(non_null_ptr, 0)` means `Some(&[])` (e.g. verifying a detached
 *     signature over an empty 0-byte message). Passing `(NULL, >0)` returns
 *     `CTAI_ERR_NULL_POINTER`.
 *   - For `sender_sk_seed_opt`: `NULL` means `None` (unsigned); non-`NULL`
 *     must point to 64 readable bytes.
 *   - No Rust panic can ever unwind across this ABI; every entry point catches
 *     panics and returns `CTAI_ERR_INTERNAL_PANIC`.
 */

#ifndef CTQC_H
#define CTQC_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* --------------------------------------------------------------------------
 * Suite Identifiers (CTAI-PQ-ENV v1)
 * -------------------------------------------------------------------------- */

/** 0x0101: X448 + ML-KEM-1024 + HQC-256 | ML-DSA-87 + SLH-DSA-256s | AES-256-GCM-SIV + RtC-384 */
#define CTAI_SUITE_SOVEREIGN_MAX_HQC      ((uint16_t)0x0101u)
/** 0x0102 (Interim Default): X448 + ML-KEM-1024 + FrodoKEM-1344-SHAKE | ML-DSA-87 + SLH-DSA-256f | XChaCha20-SIV + RtC-384 */
#define CTAI_SUITE_SOVEREIGN_MAX_FRODO    ((uint16_t)0x0102u)
/** 0x0103: X25519 + ML-KEM-1024 + HQC-256 | ML-DSA-87 + Ed25519 | XChaCha20-Poly1305 + RtC-384 (Explicitly Non-MRAE) */
#define CTAI_SUITE_SOVEREIGN_BALANCED     ((uint16_t)0x0103u)
/** 0x0112: X448 + ML-KEM-1024 + FrodoKEM-1344-SHAKE | ML-DSA-87 + SLH-DSA-256f | AES-256-GCM-SIV + TurboSHAKE256 RtC-384 */
#define CTAI_SUITE_SOVEREIGN_TURBO_MRAE   ((uint16_t)0x0112u)
/** 0x0113: X448 + ML-KEM-1024 + FrodoKEM-1344-SHAKE | ML-DSA-87 + SLH-DSA-256f | XChaCha20-TurboSIV + TurboSHAKE256 RtC-384 */
#define CTAI_SUITE_SOVEREIGN_TURBO_SW_MRAE ((uint16_t)0x0113u)
/** 0x0114 (Opt-In Non-MRAE Stream): X448 + ML-KEM-1024 + FrodoKEM-1344-SHAKE | ML-DSA-87 + SLH-DSA-256f | AEGIS-256 + TurboSHAKE256 CTX-384 */
#define CTAI_SUITE_SOVEREIGN_STREAM_AEGIS ((uint16_t)0x0114u)
/** 0x0201: IETF X-Wing (draft-11) | RFC 10073 ML-DSA-65 + Ed25519 | AES-256-GCM-SIV + RtC-384 */
#define CTAI_SUITE_INTEROP_XWING          ((uint16_t)0x0201u)
/** 0x0301 (Opt-In): NSA CNSA 2.0 Strict — ML-KEM-1024 | ML-DSA-87 | AES-256-GCM (MultiRecip forbidden) */
#define CTAI_SUITE_CNSA2_STRICT           ((uint16_t)0x0301u)

/** Default sovereign suite identifier (interim 0x0102). */
#define CTAI_SUITE_DEFAULT                CTAI_SUITE_SOVEREIGN_MAX_FRODO

/* --------------------------------------------------------------------------
 * Policy Presets
 * -------------------------------------------------------------------------- */

/** Interim default sovereign policy: accepts 0x0102 and 0x0101; rejects 0x0201, 0x0103, 0x0301. */
#define CTAI_POLICY_SOVEREIGN_MAX               ((uint32_t)0u)
/** Strict non-lattice PQ policy: accepts 0x0101; rejects 0x0102, 0x0201, 0x0103, 0x0301. */
#define CTAI_POLICY_SOVEREIGN_MAX_NON_LATTICE   ((uint32_t)1u)
/** Explicit IETF interop policy: accepts 0x0201 (and stronger MRAE suites). */
#define CTAI_POLICY_INTEROP_XWING               ((uint32_t)2u)
/** Explicit NSA CNSA 2.0 opt-in policy: permits 0x0301. */
#define CTAI_POLICY_CNSA2_STRICT_OPT_IN         ((uint32_t)3u)
/** Explicit non-MRAE opt-in policy: permits 0x0103 (CTAI-Sovereign-Balanced). */
#define CTAI_POLICY_SOVEREIGN_BALANCED_NON_MRAE ((uint32_t)4u)
/** Explicit non-MRAE streaming HFT policy: permits 0x0114 (CTAI-Sovereign-Stream-AEGIS) plus sovereign MRAE suites. */
#define CTAI_POLICY_SOVEREIGN_STREAM_HFT        ((uint32_t)5u)
/** Strict ctqc.prod.v1 sovereign allowlist: accepts ONLY 0x0102 over 0x01-0x04; rejects all other suites and 0x05/0x07. */
#define CTAI_POLICY_PRODUCTION_V1_SOVEREIGN     ((uint32_t)6u)
/** Strict ctqc.prod.v1 compact allowlist: accepts ONLY 0x0201 over 0x01-0x04; rejects all other suites and 0x05/0x07. */
#define CTAI_POLICY_PRODUCTION_V1_COMPACT       ((uint32_t)7u)
/** Strict ctqc.prod.v1 allowlist: accepts ONLY {0x0102, 0x0201} over 0x01-0x04; rejects all other suites and 0x05/0x07. */
#define CTAI_POLICY_PRODUCTION_V1_ANY           ((uint32_t)8u)

/* --------------------------------------------------------------------------
 * Multi-Recipient Modes & Envelope Types
 * -------------------------------------------------------------------------- */

#define CTAI_RECIPIENT_ROUTING_HINT ((uint32_t)0u)
#define CTAI_RECIPIENT_ANONYMOUS    ((uint32_t)1u)

#define CTAI_ENV_SINGLE_RECIP       ((uint8_t)0x01u)
#define CTAI_ENV_MULTI_RECIP        ((uint8_t)0x02u)
#define CTAI_ENV_SIGNED             ((uint8_t)0x03u)
#define CTAI_ENV_STREAM_CHUNK       ((uint8_t)0x04u)
#define CTAI_ENV_SESSION_CHANNEL    ((uint8_t)0x05u)
#define CTAI_ENV_MERKLE_BATCH_SIGNED ((uint8_t)0x07u)
#define CTAI_ENV_SEEKABLE_ARCHIVE    ((uint8_t)0x08u)

#define CTAI_FLAG_ATTACHED_SIG      ((uint16_t)0x0004u)
#define CTAI_FLAG_DETACHED_SIG      ((uint16_t)0x0001u)

/** Fixed private seed length in bytes for both KEM and signature seeds. */
#define CTAI_SEED_BYTES                ((size_t)64u)
/** Maximum number of items permitted in a single batch FFI call. */
#define CTAI_MAX_BATCH_COUNT           ((size_t)65536u)
/** Maximum aggregate byte length summed across envelopes (and detached messages) in a batch call (256 MiB). */
#define CTAI_MAX_BATCH_AGGREGATE_BYTES ((size_t)(256u * 1024u * 1024u))
/** Minimum symmetric Key Phase rotation threshold for 0x05 SessionChannel (64 frames). */
#define CTAI_SESSION_KEY_PHASE_MIN     ((uint64_t)64u)
/** Maximum symmetric Key Phase rotation threshold for 0x05 SessionChannel (1,048,576 frames). */
#define CTAI_SESSION_KEY_PHASE_MAX     ((uint64_t)1048576u)
/** Maximum number of leaves signed in a single 0x07 MerkleBatchSigned batch (65,536). */
#define CTAI_MAX_MERKLE_BATCH_LEAVES   ((size_t)65536u)
/** Maximum aggregate leaf byte length summed across a single 0x07 MerkleBatchSigned batch (256 MiB). */
#define CTAI_MAX_MERKLE_AGGREGATE_BYTES ((size_t)(256u * 1024u * 1024u))
/** Custom CTAI-CTX-v1 context schema kind (requires schema_version >= 1). */
#define CTAI_CTX_SCHEMA_CUSTOM              ((uint16_t)0u)
/** Standard enterprise object-storage CTAI-CTX-v1 schema (schema_version == 1). */
#define CTAI_CTX_SCHEMA_STANDARD_OBJECT_V1  ((uint16_t)1u)
/** Standard enterprise RPC CTAI-CTX-v1 schema (schema_version == 1, mandatory expiry bound). */
#define CTAI_CTX_SCHEMA_STANDARD_RPC_V1     ((uint16_t)2u)
/** Default memory staging cap for CtaiAtomicStreamOpener (64 MiB). */
#define CTAI_DEFAULT_ATOMIC_STREAM_MAX_BYTES ((size_t)(64u * 1024u * 1024u))

/* --------------------------------------------------------------------------
 * Status Codes (1-to-1 with Rust `CtaiError`)
 * -------------------------------------------------------------------------- */

#define CTAI_OK                          ((int32_t)0)
#define CTAI_ERR_AUTHENTICATION_FAILED   ((int32_t)-1)
#define CTAI_ERR_POLICY_VIOLATION        ((int32_t)-2)
#define CTAI_ERR_KEY_EPOCH_EXPIRED       ((int32_t)-3)
#define CTAI_ERR_MALFORMED_HEADER        ((int32_t)-4)
#define CTAI_ERR_INVALID_KEY_LENGTH      ((int32_t)-5)
#define CTAI_ERR_STREAM_STATE_VIOLATION  ((int32_t)-6)
#define CTAI_ERR_ENTROPY_FAILURE         ((int32_t)-7)
#define CTAI_ERR_FAULT_DETECTED          ((int32_t)-8)
#define CTAI_ERR_NULL_POINTER            ((int32_t)-9)
#define CTAI_ERR_INVALID_ARGUMENT        ((int32_t)-10)
#define CTAI_ERR_INTERNAL_PANIC          ((int32_t)-11)
#define CTAI_ERR_BUFFER_TOO_SMALL        ((int32_t)-12)

/* --------------------------------------------------------------------------
 * ABI Data Types
 * -------------------------------------------------------------------------- */

/** Heap-owned byte buffer allocated by Rust. Must be freed via `ctai_buffer_free`. */
typedef struct CtaiBuffer {
    uint8_t *ptr;
    size_t len;
    size_t cap;
} CtaiBuffer;

/** Non-owning read-only byte slice passed into FFI calls (e.g., recipient EK array). */
typedef struct CtaiByteSlice {
    const uint8_t *ptr;
    size_t len;
} CtaiByteSlice;

/** Non-owning read-only CTAI-CTX-v1 context key/value entry for `ctai_context_encode_canonical`. */
typedef struct CtaiContextEntry {
    const uint8_t *key;
    size_t key_len;
    const uint8_t *val;
    size_t val_len;
} CtaiContextEntry;

/** Symmetric minimum security policy enforced on both seal and open. */
typedef struct CtaiPolicy {
    uint32_t preset;
    uint32_t min_key_epoch;
    uint8_t require_sender_signature;
    uint8_t _reserved[3];
} CtaiPolicy;

/** Parsed cleartext header metadata from `ctai_inspect_header`. */
typedef struct CtaiHeaderInfo {
    uint16_t suite_id;
    uint8_t envelope_type;
    uint8_t _pad0;
    uint16_t flags;
    uint16_t _pad1;
    uint32_t key_epoch;
} CtaiHeaderInfo;

/** Opaque stateful stream sealer handle (`0x04 StreamChunk`). */
typedef struct CtaiStreamSealer CtaiStreamSealer;

/** Opaque stateful stream opener handle (`0x04 StreamChunk`). */
typedef struct CtaiStreamOpener CtaiStreamOpener;

/** Opaque pre-expanded KEM decapsulation key handle (immutable, thread-safe, zeroized on free). */
typedef struct CtaiExpandedKemKey CtaiExpandedKemKey;

/** Opaque pre-prepared signing key handle (immutable, thread-safe, zeroized on free). */
typedef struct CtaiPreparedSigKey CtaiPreparedSigKey;

/** Opaque half-open `0x05 = SessionChannel` initiator handshake handle (zeroized on free). */
typedef struct CtaiSessionPending CtaiSessionPending;

/** Opaque bidirectional `0x05 = SessionChannel` handle (zeroized on free). */
typedef struct CtaiSessionChannel CtaiSessionChannel;

/** Opaque pending async PQ PCS rekey handle for `0x05 = SessionChannel` (zeroized on free). */
typedef struct CtaiSessionPendingRekey CtaiSessionPendingRekey;

/** Opaque signed `0x07 = MerkleBatchSigned` batch handle (zeroized on free). */
typedef struct CtaiMerkleBatch CtaiMerkleBatch;

/** Opaque authenticated `0x07 = MerkleBatchSigned` Merkle root handle. */
typedef struct CtaiMerkleVerifiedRoot CtaiMerkleVerifiedRoot;

/** Opaque atomic complete-stream opener handle (`0x04 StreamChunk`, zeroized/aborted on free). */
typedef struct CtaiAtomicStreamOpener CtaiAtomicStreamOpener;

/* --------------------------------------------------------------------------
 * Metadata & Memory Lifecycle
 * -------------------------------------------------------------------------- */

/** Returns a static NUL-terminated library version string (e.g. "0.2.0-alpha.1"). */
const char *ctai_version(void);

/** Returns a static NUL-terminated human-readable description of a status code. */
const char *ctai_status_message(int32_t status);

/**
 * Cryptographically zeroizes `[0..buf->cap]` and frees `buf->ptr`.
 * Resets `buf` to `{ NULL, 0, 0 }`. Safe to call on NULL or already-freed buffers.
 */
void ctai_buffer_free(CtaiBuffer *buf);

/* --------------------------------------------------------------------------
 * Key Generation
 * -------------------------------------------------------------------------- */

/**
 * Generates a fresh 64-byte KEM private seed (from OS entropy via `CtaiDrbg`)
 * and derives its canonical wire `EncapsulationKey` bound to `key_epoch`.
 */
int32_t ctai_kem_keygen(
    uint16_t suite_id,
    uint32_t key_epoch,
    uint8_t out_sk_seed[64],
    CtaiBuffer *out_ek
);

/**
 * Generates a fresh 64-byte signing private seed (from OS entropy via `CtaiDrbg`)
 * and derives its canonical wire `VerifyingKey` bound to `key_epoch`.
 */
int32_t ctai_sig_keygen(
    uint16_t suite_id,
    uint32_t key_epoch,
    uint8_t out_sk_seed[64],
    CtaiBuffer *out_vk
);

/* --------------------------------------------------------------------------
 * 0x01 Single-Recipient Sealed Envelope (with optional inner StE signature)
 * -------------------------------------------------------------------------- */

int32_t ctai_seal(
    uint16_t suite_id,
    const CtaiPolicy *policy,
    const uint8_t *recipient_ek,
    size_t recipient_ek_len,
    const uint8_t *sender_sk_seed_opt,
    uint32_t sender_epoch,
    const uint8_t *plaintext,
    size_t plaintext_len,
    const uint8_t *aad,
    size_t aad_len,
    CtaiBuffer *out_envelope
);

int32_t ctai_open(
    uint16_t suite_id,
    const CtaiPolicy *policy,
    const uint8_t *recipient_sk_seed,
    uint32_t recipient_epoch,
    const uint8_t *expected_sender_vk_opt,
    size_t expected_sender_vk_len,
    const uint8_t *envelope,
    size_t envelope_len,
    const uint8_t *aad,
    size_t aad_len,
    CtaiBuffer *out_plaintext
);

/* --------------------------------------------------------------------------
 * 0x02 Multi-Recipient Broadcast Envelope (RoutingHint & Anonymous)
 * -------------------------------------------------------------------------- */

int32_t ctai_multi_seal(
    uint16_t suite_id,
    const CtaiPolicy *policy,
    const CtaiByteSlice *recipient_eks,
    size_t recipient_count,
    uint32_t recipient_mode,
    const uint8_t *sender_sk_seed_opt,
    uint32_t sender_epoch,
    const uint8_t *plaintext,
    size_t plaintext_len,
    const uint8_t *aad,
    size_t aad_len,
    CtaiBuffer *out_envelope
);

int32_t ctai_multi_open(
    uint16_t suite_id,
    const CtaiPolicy *policy,
    const uint8_t *recipient_sk_seed,
    uint32_t recipient_epoch,
    const uint8_t *expected_sender_vk_opt,
    size_t expected_sender_vk_len,
    const uint8_t *envelope,
    size_t envelope_len,
    const uint8_t *aad,
    size_t aad_len,
    CtaiBuffer *out_plaintext
);

/* --------------------------------------------------------------------------
 * 0x03 Standalone Signed Envelope (Attached & Detached)
 * -------------------------------------------------------------------------- */

int32_t ctai_sign(
    uint16_t suite_id,
    const CtaiPolicy *policy,
    const uint8_t *sender_sk_seed,
    uint32_t sender_epoch,
    const uint8_t *message,
    size_t message_len,
    const uint8_t *aad,
    size_t aad_len,
    uint8_t detached,
    CtaiBuffer *out_envelope
);

int32_t ctai_verify(
    uint16_t suite_id,
    const CtaiPolicy *policy,
    const uint8_t *sender_vk,
    size_t sender_vk_len,
    const uint8_t *envelope,
    size_t envelope_len,
    const uint8_t *detached_msg_opt,
    size_t detached_msg_len,
    const uint8_t *aad,
    size_t aad_len,
    CtaiBuffer *out_message_opt
);

/* --------------------------------------------------------------------------
 * 0x04 Stateful Streaming AEAD (`StreamSealer` / `StreamOpener`)
 * -------------------------------------------------------------------------- */

int32_t ctai_stream_sealer_new(
    uint16_t suite_id,
    const CtaiPolicy *policy,
    const uint8_t *recipient_ek,
    size_t recipient_ek_len,
    const uint8_t *aad,
    size_t aad_len,
    CtaiStreamSealer **out_sealer
);

int32_t ctai_stream_sealer_seal_chunk(
    CtaiStreamSealer *sealer,
    const uint8_t *plaintext,
    size_t plaintext_len,
    uint8_t is_final,
    CtaiBuffer *out_chunk
);

void ctai_stream_sealer_free(CtaiStreamSealer *sealer);

int32_t ctai_stream_opener_new(
    uint16_t suite_id,
    const CtaiPolicy *policy,
    const uint8_t *recipient_sk_seed,
    uint32_t recipient_epoch,
    const uint8_t *aad,
    size_t aad_len,
    CtaiStreamOpener **out_opener
);

int32_t ctai_stream_opener_open_chunk(
    CtaiStreamOpener *opener,
    const uint8_t *chunk,
    size_t chunk_len,
    CtaiBuffer *out_plaintext
);

int32_t ctai_stream_opener_finish(CtaiStreamOpener *opener);

void ctai_stream_opener_free(CtaiStreamOpener *opener);

/* --------------------------------------------------------------------------
 * Header Inspection (Cleartext Metadata Only — Unauthenticated Until Opened)
 * -------------------------------------------------------------------------- */

int32_t ctai_inspect_header(
    const uint8_t *envelope,
    size_t envelope_len,
    CtaiHeaderInfo *out_info
);

/* --------------------------------------------------------------------------
 * High-Frequency Cached Key Handles, Caller-Buffer Streaming & Batch FFI
 * -------------------------------------------------------------------------- */

int32_t ctai_kem_key_expand(
    uint16_t suite_id,
    const uint8_t *sk_seed,
    uint32_t key_epoch,
    CtaiExpandedKemKey **out_key
);

int32_t ctai_kem_key_expand_cached_matrix_a(
    uint16_t suite_id,
    const uint8_t *sk_seed,
    uint32_t key_epoch,
    CtaiExpandedKemKey **out_key
);

void ctai_kem_key_free(CtaiExpandedKemKey *key);

int32_t ctai_sig_key_prepare(
    uint16_t suite_id,
    const uint8_t *sk_seed,
    uint32_t key_epoch,
    CtaiPreparedSigKey **out_key
);

void ctai_sig_key_free(CtaiPreparedSigKey *key);

int32_t ctai_open_expanded(
    const CtaiExpandedKemKey *recipient_key,
    const CtaiPolicy *policy,
    const uint8_t *expected_sender_vk_opt,
    size_t expected_sender_vk_len,
    const uint8_t *envelope,
    size_t envelope_len,
    const uint8_t *aad,
    size_t aad_len,
    CtaiBuffer *out_plaintext
);

int32_t ctai_multi_open_expanded(
    const CtaiExpandedKemKey *recipient_key,
    const CtaiPolicy *policy,
    const uint8_t *expected_sender_vk_opt,
    size_t expected_sender_vk_len,
    const uint8_t *envelope,
    size_t envelope_len,
    const uint8_t *aad,
    size_t aad_len,
    CtaiBuffer *out_plaintext
);

int32_t ctai_stream_opener_new_expanded(
    const CtaiExpandedKemKey *recipient_key,
    const CtaiPolicy *policy,
    const uint8_t *aad,
    size_t aad_len,
    CtaiStreamOpener **out_opener
);

int32_t ctai_seal_prepared(
    const CtaiPreparedSigKey *sender_key,
    const CtaiPolicy *policy,
    const uint8_t *recipient_ek,
    size_t recipient_ek_len,
    const uint8_t *plaintext,
    size_t plaintext_len,
    const uint8_t *aad,
    size_t aad_len,
    CtaiBuffer *out_envelope
);

int32_t ctai_multi_seal_prepared(
    const CtaiPreparedSigKey *sender_key,
    const CtaiPolicy *policy,
    const CtaiByteSlice *recipient_eks,
    size_t recipient_count,
    uint32_t recipient_mode,
    const uint8_t *plaintext,
    size_t plaintext_len,
    const uint8_t *aad,
    size_t aad_len,
    CtaiBuffer *out_envelope
);

int32_t ctai_sign_prepared(
    const CtaiPreparedSigKey *sender_key,
    const CtaiPolicy *policy,
    const uint8_t *message,
    size_t message_len,
    const uint8_t *aad,
    size_t aad_len,
    uint8_t detached,
    CtaiBuffer *out_envelope
);

/**
 * Zero-allocation caller-buffer streaming chunk seal.
 *
 * Writes sealed wire bytes directly into `out_buf[0..out_cap]` and stores the
 * written byte length into `*out_len`.
 *
 * Required-Size Probe Contract:
 *   - If `out_cap` is smaller than required (including probing with
 *     `out_buf == NULL, out_cap == 0`), stores the exact required wire byte
 *     length into `*out_len`, leaves stream state unchanged, and returns
 *     `CTAI_ERR_BUFFER_TOO_SMALL`.
 *
 * Disjointness Contract:
 *   - `out_len` MUST be non-`NULL`.
 *   - `plaintext` (`[plaintext .. plaintext + plaintext_len)`), `out_buf`
 *     (`[out_buf .. out_buf + out_cap)`), and `out_len`
 *     (`[out_len .. out_len + sizeof(size_t))`) MUST NOT overlap in memory and
 *     MUST NOT wrap the address space. Overlapping or wrapping ranges are
 *     rejected with `CTAI_ERR_INVALID_ARGUMENT` before writing to `*out_len`
 *     or mutating stream state.
 */
int32_t ctai_stream_sealer_seal_chunk_into(
    CtaiStreamSealer *sealer,
    const uint8_t *plaintext,
    size_t plaintext_len,
    uint8_t is_final,
    uint8_t *out_buf,
    size_t out_cap,
    size_t *out_len
);

/**
 * Zero-allocation caller-buffer streaming chunk open.
 *
 * Authenticates and decrypts the next sequential chunk directly into
 * `out_buf[0..out_cap]` and stores the written plaintext byte length into
 * `*out_len`.
 *
 * Required-Size Probe Contract:
 *   - If `out_cap` is smaller than required (including probing with
 *     `out_buf == NULL, out_cap == 0`), stores the exact required plaintext
 *     byte length into `*out_len`, leaves stream state unchanged, and returns
 *     `CTAI_ERR_BUFFER_TOO_SMALL`.
 *
 * Disjointness Contract:
 *   - `out_len` MUST be non-`NULL`.
 *   - `chunk` (`[chunk .. chunk + chunk_len)`), `out_buf`
 *     (`[out_buf .. out_buf + out_cap)`), and `out_len`
 *     (`[out_len .. out_len + sizeof(size_t))`) MUST NOT overlap in memory and
 *     MUST NOT wrap the address space. Overlapping or wrapping ranges are
 *     rejected with `CTAI_ERR_INVALID_ARGUMENT` before writing to `*out_len`
 *     or mutating stream state.
 */
int32_t ctai_stream_opener_open_chunk_into(
    CtaiStreamOpener *opener,
    const uint8_t *chunk,
    size_t chunk_len,
    uint8_t *out_buf,
    size_t out_cap,
    size_t *out_len
);

/**
 * Opens up to `CTAI_MAX_BATCH_COUNT` (65,536) `0x01 = SingleRecip` envelopes
 * in a single multi-core FFI crossing using a cached `CtaiExpandedKemKey`.
 *
 * Writes each per-envelope status into `out_statuses[i]` and each decrypted
 * plaintext buffer into `out_plaintexts[i]`. Callers MUST free every returned
 * buffer via `ctai_buffer_free(&out_plaintexts[i])`.
 *
 * Batch Bounds:
 *   - `count` MUST NOT exceed `CTAI_MAX_BATCH_COUNT`.
 *   - The summed byte length across `envelopes[0..count]` MUST NOT exceed
 *     `CTAI_MAX_BATCH_AGGREGATE_BYTES` (256 MiB). Violations return
 *     `CTAI_ERR_INVALID_ARGUMENT` before allocating plaintext buffers or
 *     dispatching worker threads.
 *
 * Disjointness Contract:
 *   - When `count > 0`, `out_plaintexts` (`[out_plaintexts .. out_plaintexts +
 *     count * sizeof(CtaiBuffer))`) and `out_statuses` (`[out_statuses ..
 *     out_statuses + count * sizeof(int32_t))`) MUST be aligned, MUST NOT wrap
 *     the address space, MUST NOT overlap each other, and MUST NOT overlap
 *     `recipient_key`, `policy`, `expected_sender_vk_opt`, `envelopes`,
 *     `aads_opt`, or any per-item byte range referenced by `envelopes[i]` or
 *     `aads_opt[i]`.
 *   - Any overlap or address-space wraparound is rejected immediately with
 *     `CTAI_ERR_INVALID_ARGUMENT` before writing to any output slot.
 */
int32_t ctai_open_batch_expanded(
    const CtaiExpandedKemKey *recipient_key,
    const CtaiPolicy *policy,
    const uint8_t *expected_sender_vk_opt,
    size_t expected_sender_vk_len,
    const CtaiByteSlice *envelopes,
    const CtaiByteSlice *aads_opt,
    size_t count,
    CtaiBuffer *out_plaintexts,
    int32_t *out_statuses
);

/**
 * Verifies up to `CTAI_MAX_BATCH_COUNT` (65,536) `0x03 = Signed` envelopes in
 * a single multi-core FFI crossing, parsing `sender_vk` once and storing
 * per-item status codes in `out_statuses[i]`.
 *
 * Batch Bounds:
 *   - `count` MUST NOT exceed `CTAI_MAX_BATCH_COUNT`.
 *   - The summed byte length across `envelopes[0..count]` plus non-empty
 *     `detached_msgs_opt[0..count]` MUST NOT exceed
 *     `CTAI_MAX_BATCH_AGGREGATE_BYTES` (256 MiB). Violations return
 *     `CTAI_ERR_INVALID_ARGUMENT` before dispatching worker threads.
 *
 * Disjointness Contract:
 *   - When `count > 0`, `out_statuses` (`[out_statuses .. out_statuses +
 *     count * sizeof(int32_t))`) MUST be aligned, MUST NOT wrap the address
 *     space, and MUST NOT overlap `policy`, `sender_vk`, `envelopes`,
 *     `detached_msgs_opt`, `aads_opt`, or any per-item byte range referenced by
 *     `envelopes[i]`, `detached_msgs_opt[i]`, or `aads_opt[i]`.
 *   - Any overlap or address-space wraparound is rejected immediately with
 *     `CTAI_ERR_INVALID_ARGUMENT` before writing to any output slot.
 */
int32_t ctai_verify_batch(
    uint16_t suite_id,
    const CtaiPolicy *policy,
    const uint8_t *sender_vk,
    size_t sender_vk_len,
    const CtaiByteSlice *envelopes,
    const CtaiByteSlice *detached_msgs_opt,
    const CtaiByteSlice *aads_opt,
    size_t count,
    int32_t *out_statuses
);

/* --------------------------------------------------------------------------
 * 0x05 Bidirectional Session Channel (1-RTT PQ KEM, Key Phase, Async PCS Rekey)
 * -------------------------------------------------------------------------- */

/**
 * Initiates Flight 1 of a 2-flight 1-RTT `0x05 = SessionChannel` handshake.
 *
 * Rejects `policy->require_sender_signature != 0` with `CTAI_ERR_POLICY_VIOLATION`.
 * Callers MUST release `*out_pending` via `ctai_session_pending_free` and
 * `*out_client_hello` via `ctai_buffer_free`.
 */
int32_t ctai_session_initiate(
    uint16_t suite_id,
    const CtaiPolicy *policy,
    const uint8_t *responder_ek,
    size_t responder_ek_len,
    const uint8_t *aad_opt,
    size_t aad_len,
    CtaiSessionPending **out_pending,
    CtaiBuffer *out_client_hello
);

/**
 * Accepts Flight 1 (`client_hello`) using a cached `CtaiExpandedKemKey` whose
 * suite MUST match `suite_id` (`CTAI_ERR_INVALID_ARGUMENT` on mismatch),
 * returning the active responder channel and Flight 2 confirmation (`out_server_hello`).
 */
int32_t ctai_session_accept_expanded(
    uint16_t suite_id,
    const CtaiPolicy *policy,
    const CtaiExpandedKemKey *responder_dk,
    const uint8_t *client_hello,
    size_t client_hello_len,
    const uint8_t *aad_opt,
    size_t aad_len,
    CtaiSessionChannel **out_channel,
    CtaiBuffer *out_server_hello
);

/**
 * Completes the initiator 1-RTT handshake by authenticating `server_hello` and
 * producing `*out_channel`.
 *
 * Ownership Contract:
 *   - Consumes the internal pending handshake state (subsequent calls on the
 *     same `pending` handle return `CTAI_ERR_STREAM_STATE_VIOLATION`).
 *   - Callers MUST ALWAYS free `pending` via `ctai_session_pending_free(pending)`
 *     regardless of whether this function succeeds or fails.
 */
int32_t ctai_session_finish_initiator(
    CtaiSessionPending *pending,
    const uint8_t *server_hello,
    size_t server_hello_len,
    CtaiSessionChannel **out_channel
);

/**
 * Configures the symmetric `Key Phase` frame rotation threshold in
 * `[CTAI_SESSION_KEY_PHASE_MIN ..= CTAI_SESSION_KEY_PHASE_MAX]` (`64..=1,048,576`).
 * Out-of-range values return `CTAI_ERR_INVALID_ARGUMENT` without modifying `channel`.
 */
int32_t ctai_session_set_key_phase_limit(
    CtaiSessionChannel *channel,
    uint64_t limit
);

/**
 * Computes the exact wire byte length produced when sealing `plaintext_len`
 * bytes on `channel`.
 */
int32_t ctai_session_frame_wire_len(
    const CtaiSessionChannel *channel,
    size_t plaintext_len,
    size_t *out_wire_len
);

/**
 * Zero-allocation caller-buffer `0x05` data frame seal.
 *
 * Required-Size Probe & Disjointness Contract:
 *   - If `out_cap` is smaller than required (including probing with
 *     `out_buf == NULL, out_cap == 0`), stores the exact required wire length
 *     into `*out_written`, leaves channel state and `out_buf` unchanged, and
 *     returns `CTAI_ERR_BUFFER_TOO_SMALL`.
 *   - `plaintext`, `out_buf`, `out_written`, and `channel` MUST NOT overlap or
 *     wrap the address space (`CTAI_ERR_INVALID_ARGUMENT`).
 */
int32_t ctai_session_seal_frame_into(
    CtaiSessionChannel *channel,
    const uint8_t *plaintext,
    size_t plaintext_len,
    uint8_t *out_buf,
    size_t out_cap,
    size_t *out_written
);

/**
 * Zero-allocation caller-buffer `0x05` data frame open.
 *
 * Required-Size Probe, Failure Wipe & Disjointness Contract:
 *   - Parses the 40-byte frame header and `pt_len` before writing; if
 *     `out_cap < pt_len`, stores `pt_len` into `*out_written`, leaves replay
 *     window, channel state, and `out_buf` unchanged, and returns
 *     `CTAI_ERR_BUFFER_TOO_SMALL`.
 *   - On authentication failure, zeroizes `out_buf[0..pt_len]`, sets
 *     `*out_written = 0`, and returns `CTAI_ERR_AUTHENTICATION_FAILED`.
 *   - `frame`, `out_buf`, `out_written`, and `channel` MUST NOT overlap or
 *     wrap the address space (`CTAI_ERR_INVALID_ARGUMENT`).
 */
int32_t ctai_session_open_frame_into(
    CtaiSessionChannel *channel,
    const uint8_t *frame,
    size_t frame_len,
    uint8_t *out_buf,
    size_t out_cap,
    size_t *out_written
);

/**
 * Initiates an initiator-owned single-flight async Triple-Hedge PQ PCS rekey.
 * Callers MUST free `*out_pending_rekey` via `ctai_session_pending_rekey_free`
 * and `*out_rekey_wire` via `ctai_buffer_free`.
 */
int32_t ctai_session_initiate_pq_rekey(
    CtaiSessionChannel *channel,
    const CtaiPolicy *policy,
    const uint8_t *peer_ek,
    size_t peer_ek_len,
    CtaiSessionPendingRekey **out_pending_rekey,
    CtaiBuffer *out_rekey_wire
);

/**
 * Applies an incoming `0x05` PQ PCS rekey control message on the session
 * responder using a cached `CtaiExpandedKemKey` matching `channel`'s suite.
 */
int32_t ctai_session_apply_pq_rekey_expanded(
    CtaiSessionChannel *channel,
    const CtaiPolicy *policy,
    const CtaiExpandedKemKey *own_dk,
    const uint8_t *rekey_wire,
    size_t rekey_wire_len
);

/**
 * Atomically activates a previously prepared `CtaiSessionPendingRekey` on the
 * session initiator.
 *
 * Ownership Contract:
 *   - Consumes the internal pending rekey state once suite matching succeeds
 *     (subsequent calls return `CTAI_ERR_STREAM_STATE_VIOLATION`).
 *   - Callers MUST ALWAYS free `pending_rekey` via
 *     `ctai_session_pending_rekey_free(pending_rekey)`.
 */
int32_t ctai_session_activate_pq_rekey(
    CtaiSessionChannel *channel,
    CtaiSessionPendingRekey *pending_rekey
);

/**
 * Cancels an unactivated local PQ PCS rekey on the session initiator so a fresh
 * rekey may be initiated.
 */
int32_t ctai_session_cancel_pending_pq_rekey(
    CtaiSessionChannel *channel
);

/**
 * Queries live metadata on `channel`. Every `out_*` pointer is optional (`NULL`
 * skips writing that field); non-`NULL` output pointers MUST be mutually disjoint.
 */
int32_t ctai_session_info(
    const CtaiSessionChannel *channel,
    uint16_t *out_suite_id,
    uint32_t *out_pq_rekey_epoch,
    uint64_t *out_tx_phase_gen,
    uint64_t *out_rx_phase_gen
);

/** Zeroizes and frees a `CtaiSessionPending` handle. Safe on `NULL`. */
void ctai_session_pending_free(CtaiSessionPending *pending);

/** Zeroizes and frees a `CtaiSessionChannel` handle. Safe on `NULL`. */
void ctai_session_channel_free(CtaiSessionChannel *channel);

/** Zeroizes and frees a `CtaiSessionPendingRekey` handle. Safe on `NULL`. */
void ctai_session_pending_rekey_free(CtaiSessionPendingRekey *pending_rekey);

/* --------------------------------------------------------------------------
 * 0x07 Blinded RFC 9162 Merkle-Batched Dual-PQC Signatures
 * -------------------------------------------------------------------------- */

/**
 * Signs `1..=CTAI_MAX_MERKLE_BATCH_LEAVES` (65,536) independent messages (up to
 * `CTAI_MAX_MERKLE_AGGREGATE_BYTES`, 256 MiB summed across leaves) in a single
 * blinded RFC 9162 Merkle batch using a cached `CtaiPreparedSigKey` whose suite
 * MUST match `suite_id`.
 *
 * Callers MUST release `*out_batch` via `ctai_merkle_batch_free`.
 */
int32_t ctai_merkle_sign_batch_prepared(
    uint16_t suite_id,
    const CtaiPolicy *policy,
    const CtaiPreparedSigKey *signer_key,
    const CtaiByteSlice *messages,
    size_t msg_count,
    const uint8_t *aad_opt,
    size_t aad_len,
    CtaiMerkleBatch **out_batch
);

/** Copies the signed `0x07` canonical wire header from `batch` into `out_header`. */
int32_t ctai_merkle_batch_header(
    const CtaiMerkleBatch *batch,
    CtaiBuffer *out_header
);

/** Stores the number of leaves signed in `batch` into `*out_count`. */
int32_t ctai_merkle_batch_leaf_count(
    const CtaiMerkleBatch *batch,
    size_t *out_count
);

/**
 * Extracts the canonical wire inclusion proof (`O(log2 N)`) for `leaf_index`
 * (`0..leaf_count`). Out-of-range `leaf_index` returns `CTAI_ERR_INVALID_ARGUMENT`.
 */
int32_t ctai_merkle_batch_extract_proof(
    const CtaiMerkleBatch *batch,
    size_t leaf_index,
    CtaiBuffer *out_proof
);

/**
 * Authenticates a `0x07` Merkle batch header ONCE against `sender_vk` and
 * `policy`, returning an immutable `*out_verified_root` handle for `O(log2 N)`
 * per-item verification. Release via `ctai_merkle_verified_root_free`.
 */
int32_t ctai_merkle_verify_header(
    uint16_t suite_id,
    const CtaiPolicy *policy,
    const uint8_t *sender_vk,
    size_t sender_vk_len,
    const uint8_t *header_wire,
    size_t header_wire_len,
    const uint8_t *aad_opt,
    size_t aad_len,
    CtaiMerkleVerifiedRoot **out_verified_root
);

/**
 * Parses a canonical wire inclusion proof and verifies `message` against an
 * authenticated `CtaiMerkleVerifiedRoot` in constant time.
 */
int32_t ctai_merkle_verify_item_proof(
    const CtaiMerkleVerifiedRoot *verified_root,
    const uint8_t *message,
    size_t message_len,
    const uint8_t *proof_wire,
    size_t proof_wire_len
);

/** Zeroizes leaf blinds and frees a `CtaiMerkleBatch` handle. Safe on `NULL`. */
void ctai_merkle_batch_free(CtaiMerkleBatch *batch);

/** Frees a `CtaiMerkleVerifiedRoot` handle. Safe on `NULL`. */
void ctai_merkle_verified_root_free(CtaiMerkleVerifiedRoot *verified_root);

/* --------------------------------------------------------------------------
 * Misuse-Resistant Application Layer (CTAI-CTX-v1, Authenticated Objects,
 * Non-Repudiation Receipts, Atomic Streaming, Fault-Hardened Verification)
 * -------------------------------------------------------------------------- */

/**
 * Validates `entries[0..entry_count]` against `schema_kind` / `schema_version`
 * and encodes a deterministic, order-independent canonical `CTAI-CTX-v1` binary
 * TLV associated-data buffer into `*out_aad`.
 *
 * Schema rules:
 *   - `CTAI_CTX_SCHEMA_CUSTOM` (0): requires `schema_version >= 1`.
 *   - `CTAI_CTX_SCHEMA_STANDARD_OBJECT_V1` (1): requires `schema_version == 1`
 *     and non-empty keys `tenant`, `application`, `purpose`, `record_type`,
 *     `object_id`, `policy_version`.
 *   - `CTAI_CTX_SCHEMA_STANDARD_RPC_V1` (2): requires `schema_version == 1`,
 *     all standard object keys plus `message_id` and `expires_at_unix` (8-byte
 *     big-endian `int64_t` or ASCII decimal `int64_t`), enforcing
 *     `not_before_unix <= expires_at_unix` when both are present.
 *
 * Rejects empty entry arrays, duplicate or non-UTF-8 keys, and empty keys or
 * values. Callers MUST free `*out_aad` via `ctai_buffer_free`.
 */
int32_t ctai_context_encode_canonical(
    uint16_t schema_kind,
    uint16_t schema_version,
    const CtaiContextEntry *entries,
    size_t entry_count,
    CtaiBuffer *out_aad
);

/**
 * Seals a sender-authenticated `0x01 = SingleRecip` object bound to canonical
 * `CTAI-CTX-v1` AAD using a cached `CtaiPreparedSigKey` whose suite MUST match
 * `suite_id` and per-draw `CtaiDrbg` entropy.
 *
 * Unconditionally enforces `require_sender_signature = true` regardless of
 * `policy->require_sender_signature`. Rejects non-canonical raw AAD and `NULL`
 * `sender_key`.
 */
int32_t ctai_seal_authenticated_object_prepared(
    uint16_t suite_id,
    const CtaiPolicy *policy,
    const uint8_t *recipient_ek,
    size_t recipient_ek_len,
    const CtaiPreparedSigKey *sender_key,
    const uint8_t *plaintext,
    size_t plaintext_len,
    const uint8_t *canonical_ctx_aad,
    size_t canonical_ctx_aad_len,
    CtaiBuffer *out_envelope
);

/**
 * Opens and authenticates a sender-signed `0x01 = SingleRecip` object against a
 * mandatory `expected_sender_vk` and canonical `CTAI-CTX-v1` AAD using a cached
 * `CtaiExpandedKemKey` matching `suite_id`.
 *
 * Rejects unsigned envelopes with `CTAI_ERR_POLICY_VIOLATION` regardless of
 * `policy->require_sender_signature`.
 */
int32_t ctai_open_authenticated_object_expanded(
    uint16_t suite_id,
    const CtaiPolicy *policy,
    const CtaiExpandedKemKey *recipient_dk,
    const uint8_t *expected_sender_vk,
    size_t expected_sender_vk_len,
    const uint8_t *envelope,
    size_t envelope_len,
    const uint8_t *canonical_ctx_aad,
    size_t canonical_ctx_aad_len,
    CtaiBuffer *out_plaintext
);

/**
 * Opens a sender-signed `0x01 = SingleRecip` object using a cached
 * `CtaiExpandedKemKey` and outputs BOTH verified plaintext (`*out_plaintext`)
 * and a serialized third-party verifiable Malone-Lee `StE` non-repudiation
 * receipt (`*out_receipt`, `CTAI-RCPT-v1`).
 *
 * `out_plaintext` and `out_receipt` MUST be non-`NULL`, mutually disjoint, and
 * disjoint from all inputs. Callers MUST free both via `ctai_buffer_free`.
 */
int32_t ctai_open_authenticated_object_expanded_with_receipt(
    uint16_t suite_id,
    const CtaiPolicy *policy,
    const CtaiExpandedKemKey *recipient_dk,
    const uint8_t *expected_sender_vk,
    size_t expected_sender_vk_len,
    const uint8_t *envelope,
    size_t envelope_len,
    const uint8_t *canonical_ctx_aad,
    size_t canonical_ctx_aad_len,
    CtaiBuffer *out_plaintext,
    CtaiBuffer *out_receipt
);

/**
 * Verifies a serialized `CTAI-RCPT-v1` Sign-then-Encrypt non-repudiation
 * receipt over `(plaintext, canonical_ctx_aad)` bound to BOTH the sender's
 * public `VerifyingKey` and the expected recipient's public `EncapsulationKey`
 * (no recipient private key required).
 */
int32_t ctai_verify_ste_receipt(
    uint16_t suite_id,
    const CtaiPolicy *policy,
    const uint8_t *sender_vk,
    size_t sender_vk_len,
    const uint8_t *expected_recipient_ek,
    size_t expected_recipient_ek_len,
    const uint8_t *plaintext,
    size_t plaintext_len,
    const uint8_t *canonical_ctx_aad,
    size_t canonical_ctx_aad_len,
    const uint8_t *receipt_wire,
    size_t receipt_wire_len
);

/**
 * Initializes a `0x04 = StreamChunk` atomic complete-stream opener backed by a
 * cached `CtaiExpandedKemKey` matching `suite_id`, validated canonical
 * `CTAI-CTX-v1` AAD, and a bounded in-memory staging sink.
 *
 * If `max_output_bytes == 0`, defaults to `CTAI_DEFAULT_ATOMIC_STREAM_MAX_BYTES`
 * (64 MiB); values exceeding 256 MiB are rejected fail-closed with
 * `CTAI_ERR_INVALID_ARGUMENT`. Retains an internal reference so `recipient_dk`
 * may safely be freed before the stream finishes. Callers MUST free
 * `*out_opener` via `ctai_atomic_stream_opener_free`.
 */
int32_t ctai_atomic_stream_opener_new_expanded(
    uint16_t suite_id,
    const CtaiPolicy *policy,
    const CtaiExpandedKemKey *recipient_dk,
    const uint8_t *canonical_ctx_aad,
    size_t canonical_ctx_aad_len,
    size_t max_output_bytes,
    CtaiAtomicStreamOpener **out_opener
);

/**
 * Authenticates and stages the next sequential `0x04 = StreamChunk` frame into
 * `opener`, revealing ZERO plaintext until `ctai_atomic_stream_finish_and_commit`.
 *
 * When `out_is_final` is non-`NULL`, writes `1` if the authenticated terminal
 * chunk was processed and `0` otherwise. Any authentication, ordering, or cap
 * failure immediately poisons `opener` and zeroizes all staged plaintext.
 */
int32_t ctai_atomic_stream_push_chunk(
    CtaiAtomicStreamOpener *opener,
    const uint8_t *chunk,
    size_t chunk_len,
    uint8_t *out_is_final
);

/**
 * Verifies that the terminal `is_final == 1` chunk was authenticated and
 * atomically transfers all staged plaintext into `*out_plaintext`.
 *
 * Calling before `is_final == 1`, after any error, or more than once returns
 * `CTAI_ERR_STREAM_STATE_VIOLATION` and wipes all staged bytes. Callers MUST
 * still release `opener` via `ctai_atomic_stream_opener_free`.
 */
int32_t ctai_atomic_stream_finish_and_commit(
    CtaiAtomicStreamOpener *opener,
    CtaiBuffer *out_plaintext
);

/**
 * Aborts any uncommitted staged plaintext (zeroizing memory) and frees a
 * `CtaiAtomicStreamOpener` handle. Safe on `NULL`.
 */
void ctai_atomic_stream_opener_free(CtaiAtomicStreamOpener *opener);

/**
 * Fault-hardened verifier for attached or detached `0x03 = Signed` envelopes
 * executing double-checked verification with non-trivial verification tokens
 * against single-skip fault-injection attacks.
 *
 * `out_payload` is optional (`NULL` skips copying the verified payload, e.g.
 * for detached signatures).
 */
int32_t ctai_verify_fault_hardened(
    uint16_t suite_id,
    const CtaiPolicy *policy,
    const uint8_t *sender_vk,
    size_t sender_vk_len,
    const uint8_t *envelope,
    size_t envelope_len,
    const uint8_t *detached_payload_opt,
    size_t detached_payload_len,
    const uint8_t *aad_opt,
    size_t aad_len,
    CtaiBuffer *out_payload
);

#ifdef __cplusplus
}
#endif

#endif /* CTQC_H */
