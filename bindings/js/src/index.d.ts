/** Fixed private seed size in bytes for both KEM and signature seeds. */
export const SEED_BYTES: 64;

/** Canonical application context schema kind: custom caller-defined keys (`schemaVersion >= 1`, non-empty). */
export const CTAI_CTX_SCHEMA_CUSTOM: 0;

/** Canonical application context schema kind: standard enterprise object storage v1. */
export const CTAI_CTX_SCHEMA_STANDARD_OBJECT_V1: 1;

/** Canonical application context schema kind: standard enterprise RPC v1 (mandatory expiry bound). */
export const CTAI_CTX_SCHEMA_STANDARD_RPC_V1: 2;

/** Default maximum staged plaintext byte budget (`64 MiB`) for `openAtomicStreamExpanded`. */
export const CTAI_DEFAULT_ATOMIC_STREAM_MAX_BYTES: 67108864;

export type ContextSchemaKind =
  | typeof CTAI_CTX_SCHEMA_CUSTOM
  | typeof CTAI_CTX_SCHEMA_STANDARD_OBJECT_V1
  | typeof CTAI_CTX_SCHEMA_STANDARD_RPC_V1;

/** Required context keys for `CTAI_CTX_SCHEMA_STANDARD_OBJECT_V1`. */
export declare const STANDARD_OBJECT_V1_KEYS: readonly [
  'tenant',
  'application',
  'purpose',
  'record_type',
  'object_id',
  'policy_version',
];

/** Required context keys for `CTAI_CTX_SCHEMA_STANDARD_RPC_V1`. */
export declare const STANDARD_RPC_V1_KEYS: readonly [
  'tenant',
  'application',
  'purpose',
  'record_type',
  'object_id',
  'policy_version',
  'message_id',
  'expires_at_unix',
];

/** Frozen CTAI-PQ-ENV v1 cryptographic suite identifiers (`0x0101..0x0301`). */
export declare const Suite: Readonly<{
  readonly SOVEREIGN_MAX_HQC: 0x0101;
  readonly SOVEREIGN_MAX_FRODO: 0x0102;
  readonly SOVEREIGN_BALANCED: 0x0103;
  readonly SOVEREIGN_TURBO_MRAE: 0x0112;
  readonly SOVEREIGN_TURBO_SW_MRAE: 0x0113;
  readonly SOVEREIGN_STREAM_AEGIS: 0x0114;
  readonly INTEROP_XWING: 0x0201;
  readonly CNSA2_STRICT: 0x0301;
  readonly DEFAULT: 0x0102;
}>;

export type SuiteId = (typeof Suite)[keyof typeof Suite];

/** Symmetric security policy presets enforced on both seal and open. */
export declare const Policy: Readonly<{
  readonly SOVEREIGN_MAX: 0;
  readonly SOVEREIGN_MAX_NON_LATTICE: 1;
  readonly INTEROP_XWING: 2;
  readonly CNSA2_STRICT_OPT_IN: 3;
  readonly SOVEREIGN_BALANCED_NON_MRAE: 4;
  readonly SOVEREIGN_STREAM_HFT: 5;
  readonly PRODUCTION_V1_SOVEREIGN: 6;
  readonly PRODUCTION_V1_COMPACT: 7;
  readonly PRODUCTION_V1_ANY: 8;
}>;

export type PolicyPreset = (typeof Policy)[keyof typeof Policy];

export type ProductionV1PolicyPreset =
  | typeof Policy.PRODUCTION_V1_SOVEREIGN
  | typeof Policy.PRODUCTION_V1_COMPACT
  | typeof Policy.PRODUCTION_V1_ANY;

/** Strict `ctqc.prod.v1` allowlist policy presets (`0x0102` and/or `0x0201` over `0x01`–`0x04`). */
export declare const PRODUCTION_V1_PRESETS: readonly [
  typeof Policy.PRODUCTION_V1_SOVEREIGN,
  typeof Policy.PRODUCTION_V1_COMPACT,
  typeof Policy.PRODUCTION_V1_ANY,
];

/** Recipient slot identification mode for `0x02 MultiRecip` envelopes. */
export declare const RecipientMode: Readonly<{
  readonly ROUTING_HINT: 0;
  readonly ANONYMOUS: 1;
}>;

export type RecipientModeValue = (typeof RecipientMode)[keyof typeof RecipientMode];

/** Wire envelope type identifiers (`0x01..0x05`, `0x07..0x08`). */
export declare const EnvelopeType: Readonly<{
  readonly SINGLE_RECIP: 0x01;
  readonly MULTI_RECIP: 0x02;
  readonly SIGNED: 0x03;
  readonly STREAM_CHUNK: 0x04;
  readonly SESSION_CHANNEL: 0x05;
  readonly MERKLE_BATCH_SIGNED: 0x07;
  readonly SEEKABLE_ARCHIVE: 0x08;
}>;

export type EnvelopeTypeCode = (typeof EnvelopeType)[keyof typeof EnvelopeType];

/** Wire header flags (`CTAI-PQ-ENV v1`). */
export declare const EnvelopeFlags: Readonly<{
  readonly NONE: 0x0000;
  readonly DETACHED_SIG: 0x0001;
  readonly ATTACHED_SIG: 0x0004;
  readonly SESSION_KEY_PHASE: 0x0001;
  readonly SESSION_HANDSHAKE: 0x0002;
  readonly SESSION_REKEY: 0x0004;
  readonly SESSION_HANDSHAKE_ACK: 0x0008;
}>;

/** Status codes matching `bindings/c/ctai.h` and Rust `CtaiError`. */
export declare const Status: Readonly<{
  readonly OK: 0;
  readonly AUTHENTICATION_FAILED: -1;
  readonly POLICY_VIOLATION: -2;
  readonly KEY_EPOCH_EXPIRED: -3;
  readonly MALFORMED_HEADER: -4;
  readonly INVALID_KEY_LENGTH: -5;
  readonly STREAM_STATE_VIOLATION: -6;
  readonly ENTROPY_FAILURE: -7;
  readonly FAULT_DETECTED: -8;
  readonly NULL_POINTER: -9;
  readonly INVALID_ARGUMENT: -10;
  readonly INTERNAL_PANIC: -11;
  readonly BUFFER_TOO_SMALL: -12;
}>;

export type StatusCode = (typeof Status)[keyof typeof Status];

export type ByteInput = Uint8Array | ArrayBuffer | string;

export type ContextValueInput = Uint8Array | ArrayBuffer | string | number | bigint;

export type ContextEntriesInput =
  | Record<string, ContextValueInput>
  | ReadonlyMap<string, ContextValueInput>
  | ReadonlyArray<readonly [string, ContextValueInput]>;

export type ExpectedContextInput = ExpectedContext | Uint8Array | ArrayBuffer;

export type PolicyArg =
  | PolicyPreset
  | {
      policy?: PolicyPreset;
      minEpoch?: number;
    };

export interface EncodeCanonicalContextOptions {
  schemaKind?: ContextSchemaKind;
  schemaVersion?: number;
}

export interface EncodeCanonicalContextObjectOptions extends EncodeCanonicalContextOptions {
  entries: ContextEntriesInput;
}

/**
 * Declarative application context bound into deterministic `CTAI-CTX-v1\0` canonical AAD.
 */
export declare class ExpectedContext {
  readonly schemaKind: ContextSchemaKind;
  readonly schemaVersion: number;
  constructor(entries: ContextEntriesInput, options?: EncodeCanonicalContextOptions);
  static standardObjectV1(entries: ContextEntriesInput): ExpectedContext;
  static standardRpcV1(entries: ContextEntriesInput): ExpectedContext;
  static custom(entries: ContextEntriesInput, schemaVersion?: number): ExpectedContext;
  entries(): Array<[string, Uint8Array]>;
  toCanonicalAad(ctai: Pick<CtaiClient, 'encodeCanonicalContext'>): Uint8Array;
}

export interface SealAuthenticatedObjectPreparedOptions {
  suiteId?: SuiteId;
  suite?: SuiteId;
  policy?: PolicyPreset;
  minEpoch?: number;
  recipientEk: Uint8Array;
  senderKey: PreparedSigKey;
  plaintext: ByteInput;
  expectedContext: ExpectedContextInput;
}

export interface OpenAuthenticatedObjectExpandedOptions {
  suiteId?: SuiteId;
  suite?: SuiteId;
  policy?: PolicyPreset;
  minEpoch?: number;
  recipientKey: ExpandedKemKey;
  expectedSenderVk: Uint8Array;
  envelope: Uint8Array;
  expectedContext: ExpectedContextInput;
}

export interface OpenedAuthenticatedObjectWithReceipt {
  plaintext: Uint8Array;
  receipt: Uint8Array;
}

export interface VerifySteReceiptOptions {
  suiteId?: SuiteId;
  suite?: SuiteId;
  policy?: PolicyPreset;
  minEpoch?: number;
  senderVk: Uint8Array;
  expectedRecipientEk: Uint8Array;
  plaintext: ByteInput;
  expectedContext: ExpectedContextInput;
  receipt: Uint8Array;
}

export interface VerifySignedFaultHardenedOptions {
  suiteId?: SuiteId;
  suite?: SuiteId;
  policy?: PolicyPreset;
  minEpoch?: number;
  senderVk: Uint8Array;
  envelope: Uint8Array;
  detachedMessage?: ByteInput | null;
  aad?: ExpectedContext | ByteInput | null;
}

export interface OpenAtomicStreamExpandedOptions {
  suiteId?: SuiteId;
  suite?: SuiteId;
  policy?: PolicyPreset;
  minEpoch?: number;
  /**
   * Must be `false` or omitted. `0x04 StreamChunk` / atomic streams authenticate complete-stream
   * integrity under `ExpectedContext` rather than asymmetric sender identity, so setting
   * `requireSenderSignature: true` fails closed with `Status.POLICY_VIOLATION`.
   */
  requireSenderSignature?: boolean;
  recipientKey: ExpandedKemKey;
  expectedContext: ExpectedContextInput;
  /** Maximum staged plaintext bytes (`0` defaults to `64 MiB`; values `> 256 MiB` fail closed with `INVALID_ARGUMENT`). */
  maxOutputBytes?: number;
}

export declare function statusMessage(code: number): string;

/** Cryptographically overwrites a `Uint8Array` buffer with zeros in-place. */
export declare function zeroize(bytes: Uint8Array): void;

export declare class CtaiError extends Error {
  readonly code: number;
  readonly statusName: string;
  constructor(code: number, message?: string);
}

export interface KeygenOptions {
  suite?: SuiteId;
  epoch?: number;
}

export interface KemKeypair {
  seed: Uint8Array;
  ek: Uint8Array;
  suite: SuiteId;
  epoch: number;
  zeroize(): void;
}

export interface SigKeypair {
  seed: Uint8Array;
  vk: Uint8Array;
  suite: SuiteId;
  epoch: number;
  zeroize(): void;
}

export interface PolicyOptions {
  suite?: SuiteId;
  policy?: PolicyPreset;
  minEpoch?: number;
}

export interface SealOptions extends PolicyOptions {
  recipientEk: Uint8Array;
  plaintext: ByteInput;
  aad?: ByteInput | null;
  senderSeed?: Uint8Array | null;
  senderEpoch?: number;
  requireSenderSignature?: boolean;
}

export interface OpenOptions extends PolicyOptions {
  recipientSeed: Uint8Array;
  recipientEpoch?: number;
  envelope: Uint8Array;
  aad?: ByteInput | null;
  expectedSenderVk?: Uint8Array | null;
  requireSenderSignature?: boolean;
}

export interface MultiSealOptions extends PolicyOptions {
  recipientEks: ReadonlyArray<Uint8Array>;
  mode?: RecipientModeValue;
  plaintext: ByteInput;
  aad?: ByteInput | null;
  senderSeed?: Uint8Array | null;
  senderEpoch?: number;
  requireSenderSignature?: boolean;
}

export interface MultiOpenOptions extends OpenOptions {}

export interface SignOptions extends PolicyOptions {
  senderSeed: Uint8Array;
  senderEpoch?: number;
  message: ByteInput;
  aad?: ByteInput | null;
  detached?: boolean;
}

export interface VerifyOptions extends PolicyOptions {
  senderVk: Uint8Array;
  envelope: Uint8Array;
  detachedMessage?: ByteInput | null;
  aad?: ByteInput | null;
}

export interface StreamSealerOptions extends PolicyOptions {
  recipientEk: Uint8Array;
  aad?: ByteInput | null;
  /** Must be `false` or omitted (`0x04 StreamChunk` has no sender signature; `true` fails closed with `POLICY_VIOLATION`). */
  requireSenderSignature?: boolean;
}

export interface StreamOpenerOptions extends PolicyOptions {
  recipientSeed: Uint8Array;
  recipientEpoch?: number;
  aad?: ByteInput | null;
  /** Must be `false` or omitted (`0x04 StreamChunk` has no sender signature; `true` fails closed with `POLICY_VIOLATION`). */
  requireSenderSignature?: boolean;
}

export interface ExpandKemKeyOptions {
  seed: Uint8Array;
  suite?: SuiteId;
  epoch?: number;
  /** Pre-expands and caches public `FrodoKEM-1344` Matrix A (`3.45 MiB`) on `0x0102`, `0x0112`, `0x0113`, and `0x0114`. */
  cacheMatrixA?: boolean;
}

export interface PrepareSigKeyOptions {
  seed: Uint8Array;
  suite?: SuiteId;
  epoch?: number;
}

export interface OpenExpandedOptions {
  recipientKey: ExpandedKemKey;
  policy?: PolicyPreset;
  minEpoch?: number;
  envelope: Uint8Array;
  aad?: ByteInput | null;
  expectedSenderVk?: Uint8Array | null;
  requireSenderSignature?: boolean;
}

export interface MultiOpenExpandedOptions extends OpenExpandedOptions {}

export interface StreamOpenerExpandedOptions {
  recipientKey: ExpandedKemKey;
  policy?: PolicyPreset;
  minEpoch?: number;
  aad?: ByteInput | null;
  /** Must be `false` or omitted (`0x04 StreamChunk` has no sender signature; `true` fails closed with `POLICY_VIOLATION`). */
  requireSenderSignature?: boolean;
}

export interface SealPreparedOptions {
  senderKey: PreparedSigKey;
  policy?: PolicyPreset;
  minEpoch?: number;
  requireSenderSignature?: boolean;
  recipientEk: Uint8Array;
  plaintext: ByteInput;
  aad?: ByteInput | null;
}

export interface MultiSealPreparedOptions {
  senderKey: PreparedSigKey;
  policy?: PolicyPreset;
  minEpoch?: number;
  requireSenderSignature?: boolean;
  recipientEks: ReadonlyArray<Uint8Array>;
  mode?: RecipientModeValue;
  plaintext: ByteInput;
  aad?: ByteInput | null;
}

export interface SignPreparedOptions {
  senderKey: PreparedSigKey;
  policy?: PolicyPreset;
  minEpoch?: number;
  requireSenderSignature?: boolean;
  message: ByteInput;
  aad?: ByteInput | null;
  detached?: boolean;
}

export interface HeaderInfo {
  suite: SuiteId;
  envelopeType: EnvelopeTypeCode;
  flags: number;
  keyEpoch: number;
}

export interface SessionInitiateOptions {
  suiteId?: SuiteId;
  suite?: SuiteId;
  policy?: PolicyPreset;
  minEpoch?: number;
  /** Must be `false` or omitted (`0x05 SessionChannel` has no sender signature; `true` fails closed with `POLICY_VIOLATION`). */
  requireSenderSignature?: boolean;
  responderEk: Uint8Array;
  aad?: ByteInput | null;
}

export interface SessionInitiateResult {
  pending: SessionPending;
  clientHello: Uint8Array;
}

export interface SessionAcceptExpandedOptions {
  suiteId?: SuiteId;
  suite?: SuiteId;
  policy?: PolicyPreset;
  minEpoch?: number;
  /** Must be `false` or omitted (`0x05 SessionChannel` has no sender signature; `true` fails closed with `POLICY_VIOLATION`). */
  requireSenderSignature?: boolean;
  responderKey: ExpandedKemKey;
  clientHello: Uint8Array;
  aad?: ByteInput | null;
}

export interface SessionAcceptResult {
  channel: SessionChannel;
  serverHello: Uint8Array;
}

export interface SessionInitiatePqRekeyOptions {
  policy?: PolicyPreset;
  minEpoch?: number;
  /** Must be `false` or omitted (`true` fails closed with `POLICY_VIOLATION`). */
  requireSenderSignature?: boolean;
  peerEk: Uint8Array;
}

export interface SessionInitiatePqRekeyResult {
  pendingRekey: SessionPendingRekey;
  rekeyWire: Uint8Array;
}

export interface SessionApplyPqRekeyExpandedOptions {
  policy?: PolicyPreset;
  minEpoch?: number;
  /** Must be `false` or omitted (`true` fails closed with `POLICY_VIOLATION`). */
  requireSenderSignature?: boolean;
  ownKey: ExpandedKemKey;
  rekeyWire: Uint8Array;
}

export interface SessionInfo {
  suiteId: SuiteId;
  pqRekeyEpoch: number;
  txPhaseGeneration: number;
  rxPhaseGeneration: number;
}

export interface MerkleSignBatchPreparedOptions {
  suiteId?: SuiteId;
  suite?: SuiteId;
  policy?: PolicyPreset;
  minEpoch?: number;
  requireSenderSignature?: boolean;
  signerKey: PreparedSigKey;
  messages: ReadonlyArray<ByteInput>;
  aad?: ByteInput | null;
}

export interface MerkleVerifyHeaderOptions {
  suiteId?: SuiteId;
  suite?: SuiteId;
  policy?: PolicyPreset;
  minEpoch?: number;
  requireSenderSignature?: boolean;
  senderVk: Uint8Array;
  headerWire: Uint8Array;
  aad?: ByteInput | null;
}

/**
 * Conditional `[Symbol.dispose]()` support when `Symbol.dispose` (`ESNext.Disposable`)
 * is enabled in the consumer's TypeScript `lib`, while staying compatible with standard
 * `ES2022` / `DOM` `lib` configs.
 */
type MaybeDisposable = SymbolConstructor extends { readonly dispose: infer S }
  ? { [K in S & symbol]: () => void }
  : unknown;

/**
 * Stateful `0x04 StreamChunk` sealer.
 *
 * Also implements `[Symbol.dispose]()` (or `Symbol.for('Symbol.dispose')` fallback)
 * at runtime for Explicit Resource Management (`using`).
 */
export type StreamSealer = {
  sealChunk(plaintext: ByteInput, isFinal?: boolean): Uint8Array;
  close(): void;
} & MaybeDisposable;

/**
 * Stateful `0x04 StreamChunk` opener.
 *
 * Also implements `[Symbol.dispose]()` (or `Symbol.for('Symbol.dispose')` fallback)
 * at runtime for Explicit Resource Management (`using`).
 */
export type StreamOpener = {
  openChunk(chunk: Uint8Array): Uint8Array;
  finish(): void;
  close(): void;
} & MaybeDisposable;

/**
 * Reusable cached expanded KEM decapsulation key handle.
 *
 * Also implements `[Symbol.dispose]()` (or `Symbol.for('Symbol.dispose')` fallback)
 * at runtime for Explicit Resource Management (`using`).
 */
export type ExpandedKemKey = {
  readonly suite: SuiteId;
  readonly epoch: number;
  close(): void;
} & MaybeDisposable;

/**
 * Reusable cached prepared composite signing key handle.
 *
 * Also implements `[Symbol.dispose]()` (or `Symbol.for('Symbol.dispose')` fallback)
 * at runtime for Explicit Resource Management (`using`).
 */
export type PreparedSigKey = {
  readonly suite: SuiteId;
  readonly epoch: number;
  close(): void;
} & MaybeDisposable;

/**
 * Half-open Flight 1 initiator handle for `0x05 SessionChannel`.
 *
 * Also implements `[Symbol.dispose]()` (or `Symbol.for('Symbol.dispose')` fallback)
 * at runtime for Explicit Resource Management (`using`).
 */
export type SessionPending = {
  finish(serverHello: Uint8Array): SessionChannel;
  close(): void;
} & MaybeDisposable;

/**
 * Pending async Triple-Hedge PQ PCS rekey handle for `0x05 SessionChannel`.
 *
 * Also implements `[Symbol.dispose]()` (or `Symbol.for('Symbol.dispose')` fallback)
 * at runtime for Explicit Resource Management (`using`).
 */
export type SessionPendingRekey = {
  close(): void;
} & MaybeDisposable;

/**
 * Bidirectional high-frequency post-quantum `0x05 SessionChannel`.
 *
 * Also implements `[Symbol.dispose]()` (or `Symbol.for('Symbol.dispose')` fallback)
 * at runtime for Explicit Resource Management (`using`).
 */
export type SessionChannel = {
  setKeyPhaseLimit(limit: number | bigint): void;
  frameWireLen(plaintextLen: number): number;
  sealFrame(plaintext: ByteInput): Uint8Array;
  sealFrameInto(plaintext: ByteInput, outBuf: Uint8Array): number;
  openFrame(frame: Uint8Array): Uint8Array;
  openFrameInto(frame: Uint8Array, outBuf: Uint8Array): number;
  initiatePqRekey(options: SessionInitiatePqRekeyOptions): SessionInitiatePqRekeyResult;
  applyPqRekeyExpanded(options: SessionApplyPqRekeyExpandedOptions): void;
  activatePqRekey(pendingRekey: SessionPendingRekey): void;
  cancelPendingPqRekey(): void;
  info(): SessionInfo;
  close(): void;
} & MaybeDisposable;

/**
 * Signed `0x07 MerkleBatchSigned` batch handle enabling `$O(\log_2 N)$` proof extraction.
 *
 * Also implements `[Symbol.dispose]()` (or `Symbol.for('Symbol.dispose')` fallback)
 * at runtime for Explicit Resource Management (`using`).
 */
export type MerkleBatch = {
  headerWire(): Uint8Array;
  leafCount(): number;
  extractProof(index: number): Uint8Array;
  close(): void;
} & MaybeDisposable;

/**
 * Cryptographically authenticated `0x07 MerkleBatchSigned` root handle for `$O(\log_2 N)$`
 * per-item inclusion proof verification.
 *
 * Also implements `[Symbol.dispose]()` (or `Symbol.for('Symbol.dispose')` fallback)
 * at runtime for Explicit Resource Management (`using`).
 */
export type VerifiedMerkleRoot = {
  verifyItemProof(message: ByteInput, proofWire: Uint8Array): void;
  close(): void;
} & MaybeDisposable;

/**
 * Atomic complete-stream `0x04 StreamChunk` opener backed by `BoundedMemorySink`.
 *
 * Stages authenticated chunks without exposing decrypted plaintext until `finishAndCommit()`
 * verifies the terminal `is_final == 1` chunk via linear `VerifiedStreamReceipt`.
 * Also implements `[Symbol.dispose]()` (or `Symbol.for('Symbol.dispose')` fallback).
 */
export type AtomicStreamOpener = {
  /** Stages one authenticated chunk and returns `true` if `is_final == 1`. */
  pushChunk(chunk: Uint8Array): boolean;
  /** Verifies completion and commits staged plaintext; aborts & zeroizes on truncation/error. */
  finishAndCommit(): Uint8Array;
  /** Aborts uncommitted staged memory, zeroizes buffers, and frees the handle. Idempotent. */
  close(): void;
} & MaybeDisposable;

export interface CtaiClient {
  readonly version: string;
  kemKeygen(options?: KeygenOptions): KemKeypair;
  sigKeygen(options?: KeygenOptions): SigKeypair;
  expandKemKey(options: ExpandKemKeyOptions): ExpandedKemKey;
  prepareSigKey(options: PrepareSigKeyOptions): PreparedSigKey;
  seal(options: SealOptions): Uint8Array;
  sealPrepared(options: SealPreparedOptions): Uint8Array;
  open(options: OpenOptions): Uint8Array;
  openExpanded(options: OpenExpandedOptions): Uint8Array;
  multiSeal(options: MultiSealOptions): Uint8Array;
  multiSealPrepared(options: MultiSealPreparedOptions): Uint8Array;
  multiOpen(options: MultiOpenOptions): Uint8Array;
  multiOpenExpanded(options: MultiOpenExpandedOptions): Uint8Array;
  sign(options: SignOptions): Uint8Array;
  signPrepared(options: SignPreparedOptions): Uint8Array;
  verify(options: VerifyOptions): Uint8Array;
  createStreamSealer(options: StreamSealerOptions): StreamSealer;
  createStreamOpener(options: StreamOpenerOptions): StreamOpener;
  streamOpenerNewExpanded(options: StreamOpenerExpandedOptions): StreamOpener;
  sessionInitiate(options: SessionInitiateOptions): SessionInitiateResult;
  sessionAcceptExpanded(options: SessionAcceptExpandedOptions): SessionAcceptResult;
  merkleSignBatchPrepared(options: MerkleSignBatchPreparedOptions): MerkleBatch;
  merkleVerifyHeader(options: MerkleVerifyHeaderOptions): VerifiedMerkleRoot;
  inspectHeader(envelope: Uint8Array): HeaderInfo;
  encodeCanonicalContext(
    entries: ExpectedContext | ContextEntriesInput,
    options?: EncodeCanonicalContextOptions,
  ): Uint8Array;
  encodeCanonicalContext(options: EncodeCanonicalContextObjectOptions): Uint8Array;
  sealAuthenticatedObjectPrepared(options: SealAuthenticatedObjectPreparedOptions): Uint8Array;
  sealAuthenticatedObjectPrepared(
    suiteId: SuiteId,
    recipientEk: Uint8Array,
    senderPreparedKey: PreparedSigKey,
    plaintext: ByteInput,
    expectedCtx: ExpectedContextInput,
    policy?: PolicyArg,
  ): Uint8Array;
  openAuthenticatedObjectExpanded(options: OpenAuthenticatedObjectExpandedOptions): Uint8Array;
  openAuthenticatedObjectExpanded(
    suiteId: SuiteId,
    recipientExpandedKey: ExpandedKemKey,
    expectedSenderVk: Uint8Array,
    envelope: Uint8Array,
    expectedCtx: ExpectedContextInput,
    policy?: PolicyArg,
  ): Uint8Array;
  openAuthenticatedObjectExpandedWithReceipt(
    options: OpenAuthenticatedObjectExpandedOptions,
  ): OpenedAuthenticatedObjectWithReceipt;
  openAuthenticatedObjectExpandedWithReceipt(
    suiteId: SuiteId,
    recipientExpandedKey: ExpandedKemKey,
    expectedSenderVk: Uint8Array,
    envelope: Uint8Array,
    expectedCtx: ExpectedContextInput,
    policy?: PolicyArg,
  ): OpenedAuthenticatedObjectWithReceipt;
  verifySteReceipt(options: VerifySteReceiptOptions): void;
  verifySteReceipt(
    suiteId: SuiteId,
    senderVk: Uint8Array,
    expectedRecipientEk: Uint8Array,
    plaintext: ByteInput,
    expectedCtx: ExpectedContextInput,
    receipt: Uint8Array,
    policy?: PolicyArg,
  ): void;
  verifySignedFaultHardened(options: VerifySignedFaultHardenedOptions): Uint8Array;
  verifySignedFaultHardened(
    suiteId: SuiteId,
    senderVk: Uint8Array,
    envelope: Uint8Array,
    aad?: ExpectedContext | ByteInput | null,
    policy?: PolicyArg,
    detachedPayload?: ByteInput | null,
  ): Uint8Array;
  openAtomicStreamExpanded(options: OpenAtomicStreamExpandedOptions): AtomicStreamOpener;
  openAtomicStreamExpanded(
    suiteId: SuiteId,
    recipientExpandedKey: ExpandedKemKey,
    expectedCtx: ExpectedContextInput,
    policy?: PolicyArg,
    maxOutputBytes?: number,
  ): AtomicStreamOpener;
}

export type WasmSource = Uint8Array | ArrayBuffer | ArrayBufferView | URL | string;

/**
 * Loads and instantiates the `ctai_wasm` WebAssembly module and returns a CTAI SDK instance.
 *
 * In Node.js, `source` may be omitted (auto-resolves `CTAI_WASM_PATH` or the workspace release
 * `ctai_wasm.wasm`). In browsers, pass a `URL`, path string, `ArrayBuffer`, or `Uint8Array`.
 */
export declare function initCtai(source?: WasmSource): Promise<CtaiClient>;

export interface CreateProductionV1ClientOptions {
  /** Reuse an already-initialized `CtaiClient` instead of calling `initCtai(wasm)`. */
  client?: CtaiClient;
  /** Optional WASM module source passed to `initCtai(wasm)` when `client` is omitted. */
  wasm?: WasmSource;
  /** Pinned `ctqc.prod.v1` policy preset (defaults to `Policy.PRODUCTION_V1_SOVEREIGN`). */
  policy?: ProductionV1PolicyPreset;
  /** Minimum accepted key rotation epoch bound to all operations (defaults to `1`). */
  minEpoch?: number;
}

export interface ProductionV1Client {
  readonly version: string;
  readonly policy: ProductionV1PolicyPreset;
  readonly minEpoch: number;
  readonly defaultSuite: SuiteId;
  readonly client: CtaiClient;
  kemKeygen(options?: KeygenOptions): KemKeypair;
  sigKeygen(options?: KeygenOptions): SigKeypair;
  expandKemKey(options: ExpandKemKeyOptions): ExpandedKemKey;
  prepareSigKey(options: PrepareSigKeyOptions): PreparedSigKey;
  encodeCanonicalContext(
    entries: ExpectedContext | ContextEntriesInput,
    options?: EncodeCanonicalContextOptions,
  ): Uint8Array;
  encodeCanonicalContext(options: EncodeCanonicalContextObjectOptions): Uint8Array;
  inspectHeader(envelope: Uint8Array): HeaderInfo;
  sealAuthenticatedObject(options: Omit<SealAuthenticatedObjectPreparedOptions, 'policy' | 'minEpoch'>): Uint8Array;
  openAuthenticatedObject(options: Omit<OpenAuthenticatedObjectExpandedOptions, 'policy' | 'minEpoch'>): Uint8Array;
  openAuthenticatedObjectWithReceipt(
    options: Omit<OpenAuthenticatedObjectExpandedOptions, 'policy' | 'minEpoch'>,
  ): OpenedAuthenticatedObjectWithReceipt;
  verifySteReceipt(options: Omit<VerifySteReceiptOptions, 'policy' | 'minEpoch'>): void;
  seal(options: Omit<SealOptions, 'policy' | 'minEpoch'>): Uint8Array;
  open(options: Omit<OpenOptions, 'policy' | 'minEpoch'>): Uint8Array;
  sign(options: Omit<SignOptions, 'policy' | 'minEpoch'>): Uint8Array;
  verify(options: Omit<VerifyOptions, 'policy' | 'minEpoch'>): Uint8Array;
  verifySignedFaultHardened(options: Omit<VerifySignedFaultHardenedOptions, 'policy' | 'minEpoch'>): Uint8Array;
  createStreamSealer(options: Omit<StreamSealerOptions, 'policy' | 'minEpoch'>): StreamSealer;
  openAtomicStreamExpanded(options: Omit<OpenAtomicStreamExpandedOptions, 'policy' | 'minEpoch'>): AtomicStreamOpener;
}

/**
 * Creates a production-first `ctqc.prod.v1` client pinned to a `Policy.PRODUCTION_V1_*` preset
 * (defaulting to `Policy.PRODUCTION_V1_SOVEREIGN`). Throws `CtaiError(Status.POLICY_VIOLATION)`
 * if a non-`PRODUCTION_V1_*` policy preset is passed.
 */
export declare function createProductionV1Client(
  options?: CreateProductionV1ClientOptions,
): Promise<ProductionV1Client>;
