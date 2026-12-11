/**
 * @file Zero-dependency WebAssembly ESM SDK for CTQC (Node.js 19+/24 & Browsers).
 */

/** Fixed private seed size in bytes for both KEM and signature seeds. */
export const SEED_BYTES = 64;

/** Canonical application context schema kind: custom caller-defined keys (`schemaVersion >= 1`, non-empty). */
export const CTAI_CTX_SCHEMA_CUSTOM = 0;

/** Canonical application context schema kind: standard enterprise object storage v1. */
export const CTAI_CTX_SCHEMA_STANDARD_OBJECT_V1 = 1;

/** Canonical application context schema kind: standard enterprise RPC v1 (mandatory expiry bound). */
export const CTAI_CTX_SCHEMA_STANDARD_RPC_V1 = 2;

/** Default maximum staged plaintext byte budget (`64 MiB`) for `openAtomicStreamExpanded`. */
export const CTAI_DEFAULT_ATOMIC_STREAM_MAX_BYTES = 64 * 1024 * 1024;

/** Required context keys for `CTAI_CTX_SCHEMA_STANDARD_OBJECT_V1`. */
export const STANDARD_OBJECT_V1_KEYS = Object.freeze([
  'tenant',
  'application',
  'purpose',
  'record_type',
  'object_id',
  'policy_version',
]);

/** Required context keys for `CTAI_CTX_SCHEMA_STANDARD_RPC_V1`. */
export const STANDARD_RPC_V1_KEYS = Object.freeze([
  'tenant',
  'application',
  'purpose',
  'record_type',
  'object_id',
  'policy_version',
  'message_id',
  'expires_at_unix',
]);

/** Frozen CTAI-PQ-ENV v1 cryptographic suite identifiers (`0x0101..0x0301`). */
export const Suite = Object.freeze({
  SOVEREIGN_MAX_HQC: 0x0101,
  SOVEREIGN_MAX_FRODO: 0x0102,
  SOVEREIGN_BALANCED: 0x0103,
  SOVEREIGN_TURBO_MRAE: 0x0112,
  SOVEREIGN_TURBO_SW_MRAE: 0x0113,
  SOVEREIGN_STREAM_AEGIS: 0x0114,
  INTEROP_XWING: 0x0201,
  CNSA2_STRICT: 0x0301,
  DEFAULT: 0x0102,
});

/** Symmetric security policy presets enforced on both seal and open. */
export const Policy = Object.freeze({
  SOVEREIGN_MAX: 0,
  SOVEREIGN_MAX_NON_LATTICE: 1,
  INTEROP_XWING: 2,
  CNSA2_STRICT_OPT_IN: 3,
  SOVEREIGN_BALANCED_NON_MRAE: 4,
  SOVEREIGN_STREAM_HFT: 5,
  PRODUCTION_V1_SOVEREIGN: 6,
  PRODUCTION_V1_COMPACT: 7,
  PRODUCTION_V1_ANY: 8,
});

/** Strict `ctqc.prod.v1` allowlist policy presets (`0x0102` and/or `0x0201` over `0x01`–`0x04`). */
export const PRODUCTION_V1_PRESETS = Object.freeze([
  Policy.PRODUCTION_V1_SOVEREIGN,
  Policy.PRODUCTION_V1_COMPACT,
  Policy.PRODUCTION_V1_ANY,
]);

const PRODUCTION_V1_POLICY_SET = new Set(PRODUCTION_V1_PRESETS);

/** Recipient slot identification mode for `0x02 MultiRecip` envelopes. */
export const RecipientMode = Object.freeze({
  ROUTING_HINT: 0,
  ANONYMOUS: 1,
});

/** Wire envelope type identifiers (`0x01..0x05`, `0x07..0x08`). */
export const EnvelopeType = Object.freeze({
  SINGLE_RECIP: 0x01,
  MULTI_RECIP: 0x02,
  SIGNED: 0x03,
  STREAM_CHUNK: 0x04,
  SESSION_CHANNEL: 0x05,
  MERKLE_BATCH_SIGNED: 0x07,
  SEEKABLE_ARCHIVE: 0x08,
});

/** Wire header flags (`CTAI-PQ-ENV v1`). */
export const EnvelopeFlags = Object.freeze({
  NONE: 0x0000,
  DETACHED_SIG: 0x0001,
  ATTACHED_SIG: 0x0004,
  SESSION_KEY_PHASE: 0x0001,
  SESSION_HANDSHAKE: 0x0002,
  SESSION_REKEY: 0x0004,
  SESSION_HANDSHAKE_ACK: 0x0008,
});

/** Status codes matching `bindings/c/ctai.h` and Rust `CtaiError`. */
export const Status = Object.freeze({
  OK: 0,
  AUTHENTICATION_FAILED: -1,
  POLICY_VIOLATION: -2,
  KEY_EPOCH_EXPIRED: -3,
  MALFORMED_HEADER: -4,
  INVALID_KEY_LENGTH: -5,
  STREAM_STATE_VIOLATION: -6,
  ENTROPY_FAILURE: -7,
  FAULT_DETECTED: -8,
  NULL_POINTER: -9,
  INVALID_ARGUMENT: -10,
  INTERNAL_PANIC: -11,
  BUFFER_TOO_SMALL: -12,
});

const STATUS_DETAILS = Object.freeze({
  [Status.OK]: ['OK', 'Operation succeeded'],
  [Status.AUTHENTICATION_FAILED]: [
    'AUTHENTICATION_FAILED',
    'Cryptographic authentication or signature verification failed',
  ],
  [Status.POLICY_VIOLATION]: [
    'POLICY_VIOLATION',
    'Suite, signature requirement, or operation rejected by security policy',
  ],
  [Status.KEY_EPOCH_EXPIRED]: [
    'KEY_EPOCH_EXPIRED',
    'Key rotation epoch is retired or does not match bound key epoch',
  ],
  [Status.MALFORMED_HEADER]: [
    'MALFORMED_HEADER',
    'Malformed envelope/key header, unsupported version, or framing error',
  ],
  [Status.INVALID_KEY_LENGTH]: [
    'INVALID_KEY_LENGTH',
    'Invalid key or component byte length',
  ],
  [Status.STREAM_STATE_VIOLATION]: [
    'STREAM_STATE_VIOLATION',
    'Streaming sequence, handle state, or finalization contract violated',
  ],
  [Status.ENTROPY_FAILURE]: [
    'ENTROPY_FAILURE',
    'Host CSPRNG or DRBG entropy failure',
  ],
  [Status.FAULT_DETECTED]: [
    'FAULT_DETECTED',
    'Computational fault detected during verify-after-sign',
  ],
  [Status.NULL_POINTER]: [
    'NULL_POINTER',
    'Unexpected null pointer across WASM ABI boundary',
  ],
  [Status.INVALID_ARGUMENT]: [
    'INVALID_ARGUMENT',
    'Invalid suite identifier, policy preset, mode, or argument',
  ],
  [Status.INTERNAL_PANIC]: [
    'INTERNAL_PANIC',
    'Internal panic trapped safely at WASM boundary',
  ],
  [Status.BUFFER_TOO_SMALL]: [
    'BUFFER_TOO_SMALL',
    'Caller-provided output buffer is too small',
  ],
});

/**
 * Returns a human-readable description for a CTAI status code.
 * @param {number} code
 * @returns {string}
 */
export function statusMessage(code) {
  const entry = STATUS_DETAILS[code];
  return entry ? entry[1] : `Unknown CTAI status code (${code})`;
}

/** Error thrown whenever any CTAI operation rejects or fails validation. */
export class CtaiError extends Error {
  /**
   * @param {number} code
   * @param {string} [message]
   */
  constructor(code, message) {
    const entry = STATUS_DETAILS[code];
    const statusName = entry ? entry[0] : 'UNKNOWN_ERROR';
    const desc = message ?? (entry ? entry[1] : `Unknown CTAI error (${code})`);
    super(`[${statusName} (${code})] ${desc}`);
    this.name = 'CtaiError';
    this.code = code;
    this.statusName = statusName;
  }
}

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder();
const DISPOSE_SYMBOL = Symbol.dispose ?? Symbol.for('Symbol.dispose');
const MAX_RECIPIENTS = 64;
const MAX_MERKLE_BATCH_ITEMS = 65536;
const MAX_MERKLE_BATCH_AGGREGATE_BYTES = 256 * 1024 * 1024;
const MAX_ATOMIC_STREAM_MAX_BYTES = 256 * 1024 * 1024;
const MAX_WEBCRYPTO_BYTES = 65536;
const CTX_ENTRIES = Symbol('ctai.ctxEntries');

function encodeI64Be(value, label) {
  let bi;
  if (typeof value === 'bigint') {
    if (value < -(1n << 63n) || value > (1n << 63n) - 1n) {
      throw new CtaiError(Status.INVALID_ARGUMENT, `${label} must fit in signed int64`);
    }
    bi = value;
  } else {
    if (!Number.isSafeInteger(value)) {
      throw new CtaiError(Status.INVALID_ARGUMENT, `${label} must be a safe integer or bigint`);
    }
    bi = BigInt(value);
  }
  const buf = new Uint8Array(8);
  new DataView(buf.buffer).setBigInt64(0, bi, false);
  return buf;
}

function normalizeContextValue(key, value) {
  if (typeof value === 'string') {
    return textEncoder.encode(value);
  }
  if (value instanceof Uint8Array) {
    return value.slice();
  }
  if (value instanceof ArrayBuffer) {
    return new Uint8Array(value).slice();
  }
  if (
    (typeof value === 'number' || typeof value === 'bigint') &&
    (key === 'expires_at_unix' || key === 'not_before_unix')
  ) {
    return encodeI64Be(value, `context["${key}"]`);
  }
  throw new CtaiError(
    Status.INVALID_ARGUMENT,
    `context value for "${key}" must be a string, Uint8Array, or ArrayBuffer (or integer timestamp for expires_at_unix/not_before_unix)`,
  );
}

function extractContextEntries(entries) {
  if (entries instanceof ExpectedContext) {
    return entries[CTX_ENTRIES]();
  }
  /** @type {Array<[string, Uint8Array]>} */
  const pairs = [];
  if (entries instanceof Map) {
    for (const [k, v] of entries.entries()) {
      if (typeof k !== 'string') {
        throw new CtaiError(Status.INVALID_ARGUMENT, 'context keys must be strings');
      }
      pairs.push([k, normalizeContextValue(k, v)]);
    }
    return pairs;
  }
  if (Array.isArray(entries)) {
    for (let i = 0; i < entries.length; i += 1) {
      const pair = entries[i];
      if (!Array.isArray(pair) || pair.length !== 2 || typeof pair[0] !== 'string') {
        throw new CtaiError(
          Status.INVALID_ARGUMENT,
          `context entry at index ${i} must be a [string, value] tuple`,
        );
      }
      pairs.push([pair[0], normalizeContextValue(pair[0], pair[1])]);
    }
    return pairs;
  }
  if (
    entries !== null &&
    typeof entries === 'object' &&
    !ArrayBuffer.isView(entries) &&
    !(entries instanceof ArrayBuffer)
  ) {
    for (const [k, v] of Object.entries(entries)) {
      pairs.push([k, normalizeContextValue(k, v)]);
    }
    return pairs;
  }
  throw new CtaiError(
    Status.INVALID_ARGUMENT,
    'context entries must be a plain object, Map, array of [key, value] tuples, or ExpectedContext',
  );
}

function packContextEntriesBlob(pairs) {
  if (pairs.length > 0xffffffff) {
    throw new CtaiError(Status.POLICY_VIOLATION, 'too many context entries');
  }
  let total = 4;
  /** @type {Array<[Uint8Array, Uint8Array]>} */
  const encoded = new Array(pairs.length);
  for (let i = 0; i < pairs.length; i += 1) {
    const [key, valBytes] = pairs[i];
    const keyBytes = textEncoder.encode(key);
    if (keyBytes.byteLength > 0xffff) {
      throw new CtaiError(
        Status.POLICY_VIOLATION,
        `context key "${key}" exceeds 65535 UTF-8 bytes`,
      );
    }
    if (valBytes.byteLength > 0xffffffff) {
      throw new CtaiError(
        Status.POLICY_VIOLATION,
        `context value for "${key}" exceeds uint32 byte length`,
      );
    }
    encoded[i] = [keyBytes, valBytes];
    total += 2 + keyBytes.byteLength + 4 + valBytes.byteLength;
  }
  const blob = new Uint8Array(total);
  const dv = new DataView(blob.buffer);
  dv.setUint32(0, encoded.length, false);
  let offset = 4;
  for (let i = 0; i < encoded.length; i += 1) {
    const [keyBytes, valBytes] = encoded[i];
    dv.setUint16(offset, keyBytes.byteLength, false);
    offset += 2;
    blob.set(keyBytes, offset);
    offset += keyBytes.byteLength;
    dv.setUint32(offset, valBytes.byteLength, false);
    offset += 4;
    blob.set(valBytes, offset);
    offset += valBytes.byteLength;
  }
  return blob;
}

/**
 * Declarative application context bound into deterministic `CTAI-CTX-v1\0` canonical AAD.
 */
export class ExpectedContext {
  #schemaKind;
  #schemaVersion;
  #entries;

  /**
   * @param {Record<string, Uint8Array | ArrayBuffer | string | number | bigint> | Map<string, Uint8Array | ArrayBuffer | string | number | bigint> | ReadonlyArray<readonly [string, Uint8Array | ArrayBuffer | string | number | bigint]>} entries
   * @param {{ schemaKind?: number, schemaVersion?: number }} [options]
   */
  constructor(
    entries,
    { schemaKind = CTAI_CTX_SCHEMA_STANDARD_OBJECT_V1, schemaVersion = 1 } = {},
  ) {
    this.#schemaKind = assertU32(schemaKind, 'schemaKind');
    this.#schemaVersion = assertU32(schemaVersion, 'schemaVersion');
    this.#entries = extractContextEntries(entries);
  }

  /** Creates a `CTAI_CTX_SCHEMA_STANDARD_OBJECT_V1` context. */
  static standardObjectV1(entries) {
    return new ExpectedContext(entries, {
      schemaKind: CTAI_CTX_SCHEMA_STANDARD_OBJECT_V1,
      schemaVersion: 1,
    });
  }

  /** Creates a `CTAI_CTX_SCHEMA_STANDARD_RPC_V1` context. */
  static standardRpcV1(entries) {
    return new ExpectedContext(entries, {
      schemaKind: CTAI_CTX_SCHEMA_STANDARD_RPC_V1,
      schemaVersion: 1,
    });
  }

  /** Creates a `CTAI_CTX_SCHEMA_CUSTOM` context (`schemaVersion >= 1`). */
  static custom(entries, schemaVersion = 1) {
    return new ExpectedContext(entries, {
      schemaKind: CTAI_CTX_SCHEMA_CUSTOM,
      schemaVersion,
    });
  }

  get schemaKind() {
    return this.#schemaKind;
  }

  get schemaVersion() {
    return this.#schemaVersion;
  }

  /** Returns a defensive copy of the `[key, valueBytes]` entries. */
  entries() {
    return this.#entries.map(([k, v]) => [k, v.slice()]);
  }

  /**
   * Validates and canonically encodes this context into `CTAI-CTX-v1\0` AAD using `ctai`.
   * @param {{ encodeCanonicalContext(ctx: ExpectedContext): Uint8Array }} ctai
   * @returns {Uint8Array}
   */
  toCanonicalAad(ctai) {
    if (!ctai || typeof ctai.encodeCanonicalContext !== 'function') {
      throw new CtaiError(
        Status.INVALID_ARGUMENT,
        'toCanonicalAad(ctai) requires an initialized CTAI client',
      );
    }
    return ctai.encodeCanonicalContext(this);
  }

  [CTX_ENTRIES]() {
    return this.#entries;
  }
}

function parsePolicyParam(policyArg) {
  if (policyArg === undefined || policyArg === null) {
    return { policy: Policy.SOVEREIGN_MAX, minEpoch: 1 };
  }
  if (typeof policyArg === 'number') {
    return { policy: assertPolicy(policyArg), minEpoch: 1 };
  }
  if (typeof policyArg === 'object') {
    return {
      policy: assertPolicy(policyArg.policy ?? Policy.SOVEREIGN_MAX),
      minEpoch: assertU32(policyArg.minEpoch ?? 1, 'minEpoch'),
    };
  }
  throw new CtaiError(
    Status.INVALID_ARGUMENT,
    'policy must be a Policy preset integer or { policy?, minEpoch? } object',
  );
}

/**
 * Cryptographically overwrites a `Uint8Array` buffer with zeros in-place.
 * @param {Uint8Array} bytes
 */
export function zeroize(bytes) {
  assertUint8Array(bytes, 'bytes').fill(0);
}

function isNodeRuntime() {
  return (
    typeof process !== 'undefined' &&
    process !== null &&
    typeof process.versions === 'object' &&
    process.versions !== null &&
    typeof process.versions.node === 'string'
  );
}

function assertUint8Array(value, label) {
  if (!(value instanceof Uint8Array)) {
    throw new CtaiError(Status.INVALID_ARGUMENT, `${label} must be a Uint8Array`);
  }
  return value;
}

function assertSeed64(value, label) {
  const bytes = assertUint8Array(value, label);
  if (bytes.byteLength !== SEED_BYTES) {
    throw new CtaiError(
      Status.INVALID_KEY_LENGTH,
      `${label} must be exactly ${SEED_BYTES} bytes (got ${bytes.byteLength})`,
    );
  }
  return bytes;
}

function toByteSlice(value, label) {
  if (typeof value === 'string') {
    return textEncoder.encode(value);
  }
  if (value instanceof Uint8Array) {
    return value;
  }
  if (value instanceof ArrayBuffer) {
    return new Uint8Array(value);
  }
  throw new CtaiError(
    Status.INVALID_ARGUMENT,
    `${label} must be a Uint8Array, ArrayBuffer, or string`,
  );
}

function toOptionalByteSlice(value, label) {
  if (value === undefined || value === null) {
    return new Uint8Array(0);
  }
  return toByteSlice(value, label);
}

function assertU32(value, label) {
  if (!Number.isInteger(value) || value < 0 || value > 0xffffffff) {
    throw new CtaiError(Status.INVALID_ARGUMENT, `${label} must be a uint32 integer`);
  }
  return value >>> 0;
}

function assertU64BigInt(value, label) {
  if (typeof value === 'bigint') {
    if (value < 0n || value > 0xffffffffffffffffn) {
      throw new CtaiError(Status.INVALID_ARGUMENT, `${label} must be a uint64 integer`);
    }
    return value;
  }
  if (!Number.isSafeInteger(value) || value < 0) {
    throw new CtaiError(
      Status.INVALID_ARGUMENT,
      `${label} must be a non-negative safe integer or bigint`,
    );
  }
  return BigInt(value);
}

function assertSuite(value) {
  if (!Number.isInteger(value) || value < 0 || value > 0xffff) {
    throw new CtaiError(Status.INVALID_ARGUMENT, 'suite must be a uint16 suite identifier');
  }
  return value & 0xffff;
}

function resolveSuiteOption(options, fallbackSuite = Suite.DEFAULT) {
  if (
    options.suiteId !== undefined &&
    options.suite !== undefined &&
    options.suiteId !== options.suite
  ) {
    throw new CtaiError(
      Status.INVALID_ARGUMENT,
      'suiteId and suite must match when both are provided',
    );
  }
  return assertSuite(options.suiteId ?? options.suite ?? fallbackSuite);
}

function assertPolicy(value) {
  return assertU32(value, 'policy');
}

function packRecipientEks(recipientEks) {
  if (!Array.isArray(recipientEks)) {
    throw new CtaiError(Status.INVALID_ARGUMENT, 'recipientEks must be an array of Uint8Array');
  }
  if (recipientEks.length === 0 || recipientEks.length > MAX_RECIPIENTS) {
    throw new CtaiError(
      Status.MALFORMED_HEADER,
      `recipientEks must contain between 1 and ${MAX_RECIPIENTS} recipients (got ${recipientEks.length})`,
    );
  }
  let total = 4;
  for (let i = 0; i < recipientEks.length; i += 1) {
    const ek = assertUint8Array(recipientEks[i], `recipientEks[${i}]`);
    total += 4 + ek.byteLength;
  }
  const packed = new Uint8Array(total);
  const dv = new DataView(packed.buffer);
  dv.setUint32(0, recipientEks.length, true);
  let offset = 4;
  for (let i = 0; i < recipientEks.length; i += 1) {
    const ek = recipientEks[i];
    dv.setUint32(offset, ek.byteLength, true);
    offset += 4;
    packed.set(ek, offset);
    offset += ek.byteLength;
  }
  return packed;
}

async function importNodeFs() {
  const mod = 'node:fs/promises';
  return import(/* @vite-ignore */ /* webpackIgnore: true */ mod);
}

async function importNodeUrl() {
  const mod = 'node:url';
  return import(/* @vite-ignore */ /* webpackIgnore: true */ mod);
}

function resolveWorkspaceWasmPath(fileURLToPath) {
  const relParts = [
    '..',
    '..',
    '..',
    'target',
    'wasm32-unknown-unknown',
    'release',
    'ctai_wasm.wasm',
  ];
  const baseUrl = import.meta.url;
  return fileURLToPath(new URL(relParts.join('/'), baseUrl));
}

async function instantiateWasm(source, imports) {
  if (source instanceof Uint8Array || source instanceof ArrayBuffer) {
    const { instance } = await WebAssembly.instantiate(source, imports);
    return instance;
  }
  if (ArrayBuffer.isView(source)) {
    const view = new Uint8Array(source.buffer, source.byteOffset, source.byteLength);
    const { instance } = await WebAssembly.instantiate(view, imports);
    return instance;
  }

  const node = isNodeRuntime();
  if (source === undefined || source === null) {
    if (node) {
      const envPath = process.env?.CTAI_WASM_PATH;
      const { readFile } = await importNodeFs();
      let target;
      let fromDefaultFallback = false;
      if (envPath && envPath.length > 0) {
        if (/^file:/i.test(envPath)) {
          const { fileURLToPath } = await importNodeUrl();
          target = fileURLToPath(envPath);
        } else {
          target = envPath;
        }
      } else {
        const { fileURLToPath } = await importNodeUrl();
        target = resolveWorkspaceWasmPath(fileURLToPath);
        fromDefaultFallback = true;
      }
      let bytes;
      try {
        bytes = await readFile(target);
      } catch (err) {
        if (fromDefaultFallback && err && err.code === 'ENOENT') {
          throw new Error(
            `CTAI WASM module not found at ${target}. In standalone npm installs pass initCtai(wasmUrlOrBytes) or set CTAI_WASM_PATH; in a git checkout build with: RUSTFLAGS="-C target-feature=+simd128" cargo build --release -p ctai-wasm --target wasm32-unknown-unknown`,
            { cause: err },
          );
        }
        throw err;
      }
      const { instance } = await WebAssembly.instantiate(bytes, imports);
      return instance;
    }
    throw new CtaiError(
      Status.INVALID_ARGUMENT,
      'initCtai(source) requires a URL, string, ArrayBuffer, or Uint8Array in browsers',
    );
  }

  const isUrlObj = source instanceof URL;
  const isString = typeof source === 'string';
  if (!isUrlObj && !isString) {
    throw new CtaiError(
      Status.INVALID_ARGUMENT,
      'initCtai(source) expects undefined, URL, string, ArrayBuffer, or Uint8Array',
    );
  }

  const isFileUrl =
    (isUrlObj && source.protocol === 'file:') ||
    (isString && /^file:/i.test(source));
  const isFetchScheme =
    (isUrlObj && source.protocol !== 'file:') ||
    (isString && /^(?:https?|data|blob):/i.test(source));

  if (node && isFileUrl) {
    const [{ readFile }, { fileURLToPath }] = await Promise.all([
      importNodeFs(),
      importNodeUrl(),
    ]);
    const bytes = await readFile(fileURLToPath(source));
    const { instance } = await WebAssembly.instantiate(bytes, imports);
    return instance;
  }

  if (node && isString && !isFetchScheme) {
    const { readFile } = await importNodeFs();
    const bytes = await readFile(source);
    const { instance } = await WebAssembly.instantiate(bytes, imports);
    return instance;
  }

  const response = await fetch(source);
  if (!response.ok) {
    throw new Error(`Failed to fetch CTAI WASM module (${response.status} ${response.statusText})`);
  }
  if (typeof WebAssembly.instantiateStreaming === 'function') {
    try {
      const { instance } = await WebAssembly.instantiateStreaming(response.clone(), imports);
      return instance;
    } catch {
      // Fallback when server sends non-`application/wasm` Content-Type.
    }
  }
  const bytes = await response.arrayBuffer();
  const { instance } = await WebAssembly.instantiate(bytes, imports);
  return instance;
}

/**
 * Loads and instantiates the `ctai_wasm` WebAssembly module and returns a CTAI SDK instance.
 *
 * @param {Uint8Array | ArrayBuffer | ArrayBufferView | URL | string} [source]
 * @returns {Promise<CtaiClient>}
 */
export async function initCtai(source) {
  /** @type {WebAssembly.Memory | null} */
  let memory = null;

  const imports = {
    env: {
      /**
       * Host CSPRNG bridge backed by `globalThis.crypto.getRandomValues` in <= 64 KiB chunks.
       * @param {number} ptr
       * @param {number} len
       * @returns {number}
       */
      ctai_get_random(ptr, len) {
        try {
          const byteLen = len >>> 0;
          if (byteLen === 0) {
            return Status.OK;
          }
          const cryptoObj = globalThis.crypto;
          if (!cryptoObj || typeof cryptoObj.getRandomValues !== 'function' || !memory) {
            return Status.ENTROPY_FAILURE;
          }
          const view = new Uint8Array(memory.buffer, ptr >>> 0, byteLen);
          for (let offset = 0; offset < byteLen; offset += MAX_WEBCRYPTO_BYTES) {
            const chunkLen = Math.min(MAX_WEBCRYPTO_BYTES, byteLen - offset);
            cryptoObj.getRandomValues(view.subarray(offset, offset + chunkLen));
          }
          return Status.OK;
        } catch {
          return Status.ENTROPY_FAILURE;
        }
      },
    },
  };

  const instance = await instantiateWasm(source, imports);
  const exports = instance.exports;
  if (!(exports.memory instanceof WebAssembly.Memory)) {
    throw new CtaiError(Status.INTERNAL_PANIC, 'ctai_wasm module does not export linear memory');
  }
  memory = exports.memory;

  const wasmAlloc = exports.ctai_wasm_alloc;
  const wasmDeallocZeroize = exports.ctai_wasm_dealloc_zeroize;
  const wasmFreeBuf = typeof exports.ctai_wasm_free_buf === 'function'
    ? exports.ctai_wasm_free_buf
    : wasmDeallocZeroize;
  const wasmScratchPtr = exports.ctai_wasm_scratch_ptr;
  const wasmScratchLen = exports.ctai_wasm_scratch_len;
  const wasmScratchZeroize = exports.ctai_wasm_scratch_zeroize;
  const scratchBasePtr = typeof wasmScratchPtr === 'function' ? (wasmScratchPtr() >>> 0) : 0;
  const scratchTotalLen = typeof wasmScratchLen === 'function' ? (wasmScratchLen() >>> 0) : 0;
  const hasScratch =
    scratchBasePtr !== 0 &&
    scratchTotalLen > 8 &&
    typeof wasmScratchZeroize === 'function' &&
    typeof exports.ctai_wasm_stream_sealer_seal_chunk_into === 'function' &&
    typeof exports.ctai_wasm_stream_opener_open_chunk_into === 'function';
  const hasSessionScratch =
    scratchBasePtr !== 0 &&
    scratchTotalLen > 8 &&
    typeof wasmScratchZeroize === 'function' &&
    typeof exports.ctai_wasm_session_seal_frame_into === 'function' &&
    typeof exports.ctai_wasm_session_open_frame_into === 'function';

  const versionPtr = exports.ctai_wasm_version_ptr() >>> 0;
  const versionLen = exports.ctai_wasm_version_len() >>> 0;
  const version = textDecoder.decode(new Uint8Array(memory.buffer, versionPtr, versionLen));

  function allocRaw(len) {
    if (len === 0) {
      return 0;
    }
    if (len > 0x7fffffff) {
      throw new CtaiError(
        Status.INVALID_ARGUMENT,
        `WASM allocation length ${len} exceeds maximum 0x7fffffff`,
      );
    }
    const ptr = wasmAlloc(len) >>> 0;
    if (ptr === 0) {
      throw new CtaiError(Status.INVALID_ARGUMENT, `WASM allocation of ${len} bytes failed`);
    }
    return ptr;
  }

  function freeRaw(ptr, len) {
    if (ptr !== 0 && len > 0) {
      wasmDeallocZeroize(ptr >>> 0, len >>> 0);
    }
  }

  function freeOutBuf(ptr, len) {
    if (ptr !== 0 && len > 0) {
      wasmFreeBuf(ptr >>> 0, len >>> 0);
    }
  }

  /**
   * Executes `fn(scope)` and guarantees cryptographic zeroization + deallocation of all
   * WASM heap buffers (inputs, secrets, and returned outputs) on both return and throw.
   */
  function withScope(fn) {
    /** @type {Array<[number, number]>} */
    const tempAllocs = [];
    /** @type {Array<[number, number]>} */
    const outAllocs = [];
    /** @type {Array<Uint8Array>} */
    const tempJsBuffers = [];

    const scope = {
      toByteSlice(value, label) {
        if (typeof value === 'string') {
          const encoded = textEncoder.encode(value);
          tempJsBuffers.push(encoded);
          return encoded;
        }
        return toByteSlice(value, label);
      },
      toOptionalByteSlice(value, label) {
        if (value === undefined || value === null) {
          return new Uint8Array(0);
        }
        return scope.toByteSlice(value, label);
      },
      allocRaw(len) {
        const ptr = allocRaw(len);
        if (ptr !== 0) {
          tempAllocs.push([ptr, len]);
        }
        return ptr;
      },
      allocBytes(bytes) {
        if (bytes.byteLength === 0) {
          return { ptr: 0, len: 0 };
        }
        const ptr = scope.allocRaw(bytes.byteLength);
        new Uint8Array(memory.buffer, ptr, bytes.byteLength).set(bytes);
        return { ptr, len: bytes.byteLength };
      },
      allocNonNullBytes(bytes) {
        if (bytes.byteLength === 0) {
          const ptr = scope.allocRaw(1);
          return { ptr, len: 0 };
        }
        return scope.allocBytes(bytes);
      },
      allocOutPair() {
        const ptr = scope.allocRaw(8);
        return { ptrSlot: ptr, lenSlot: ptr + 4 };
      },
      takeOutBuffer(pair) {
        const dv = new DataView(memory.buffer);
        const outPtr = dv.getUint32(pair.ptrSlot, true);
        const outLen = dv.getUint32(pair.lenSlot, true);
        if (outPtr !== 0 && outLen > 0) {
          dv.setUint32(pair.ptrSlot, 0, true);
          dv.setUint32(pair.lenSlot, 0, true);
          outAllocs.push([outPtr, outLen]);
          return new Uint8Array(memory.buffer, outPtr, outLen).slice();
        }
        return new Uint8Array(0);
      },
      freeOutPair(pair) {
        const dv = new DataView(memory.buffer);
        const outPtr = dv.getUint32(pair.ptrSlot, true);
        const outLen = dv.getUint32(pair.lenSlot, true);
        if (outPtr !== 0 && outLen > 0) {
          dv.setUint32(pair.ptrSlot, 0, true);
          dv.setUint32(pair.lenSlot, 0, true);
          freeOutBuf(outPtr, outLen);
        }
      },
      readU32(ptr) {
        return new DataView(memory.buffer).getUint32(ptr, true);
      },
      readI32(ptr) {
        return new DataView(memory.buffer).getInt32(ptr, true);
      },
      readU16(ptr) {
        return new DataView(memory.buffer).getUint16(ptr, true);
      },
      readU8(ptr) {
        return new DataView(memory.buffer).getUint8(ptr);
      },
      readSeed64(ptr) {
        return new Uint8Array(memory.buffer, ptr, SEED_BYTES).slice();
      },
    };

    try {
      return fn(scope);
    } finally {
      for (let i = tempJsBuffers.length - 1; i >= 0; i -= 1) {
        tempJsBuffers[i].fill(0);
      }
      for (let i = outAllocs.length - 1; i >= 0; i -= 1) {
        const [p, l] = outAllocs[i];
        freeOutBuf(p, l);
      }
      for (let i = tempAllocs.length - 1; i >= 0; i -= 1) {
        const [p, l] = tempAllocs[i];
        freeRaw(p, l);
      }
    }
  }

  const sealerRegistry = typeof FinalizationRegistry === 'function'
    ? new FinalizationRegistry((handle) => {
        if (handle !== 0) {
          exports.ctai_wasm_stream_sealer_free(handle);
        }
      })
    : null;

  const openerRegistry = typeof FinalizationRegistry === 'function'
    ? new FinalizationRegistry((handle) => {
        if (handle !== 0) {
          exports.ctai_wasm_stream_opener_free(handle);
        }
      })
    : null;

  const kemKeyRegistry = typeof FinalizationRegistry === 'function'
    ? new FinalizationRegistry((handle) => {
        if (handle !== 0) {
          exports.ctai_wasm_kem_key_free(handle);
        }
      })
    : null;

  const sigKeyRegistry = typeof FinalizationRegistry === 'function'
    ? new FinalizationRegistry((handle) => {
        if (handle !== 0) {
          exports.ctai_wasm_sig_key_free(handle);
        }
      })
    : null;

  const sessionPendingRegistry = typeof FinalizationRegistry === 'function'
    ? new FinalizationRegistry((handle) => {
        if (handle !== 0) {
          exports.ctai_wasm_session_pending_free(handle);
        }
      })
    : null;

  const sessionChannelRegistry = typeof FinalizationRegistry === 'function'
    ? new FinalizationRegistry((handle) => {
        if (handle !== 0) {
          exports.ctai_wasm_session_channel_free(handle);
        }
      })
    : null;

  const sessionPendingRekeyRegistry = typeof FinalizationRegistry === 'function'
    ? new FinalizationRegistry((handle) => {
        if (handle !== 0) {
          exports.ctai_wasm_session_pending_rekey_free(handle);
        }
      })
    : null;

  const merkleBatchRegistry = typeof FinalizationRegistry === 'function'
    ? new FinalizationRegistry((handle) => {
        if (handle !== 0) {
          exports.ctai_wasm_merkle_batch_free(handle);
        }
      })
    : null;

  const merkleRootRegistry = typeof FinalizationRegistry === 'function'
    ? new FinalizationRegistry((handle) => {
        if (handle !== 0) {
          exports.ctai_wasm_merkle_verified_root_free(handle);
        }
      })
    : null;

  const atomicOpenerRegistry = typeof FinalizationRegistry === 'function'
    ? new FinalizationRegistry((handle) => {
        if (handle !== 0) {
          exports.ctai_wasm_atomic_stream_opener_free(handle);
        }
      })
    : null;

  function encodeCanonicalContextPairs(pairs, schemaKind, schemaVersion) {
    const blob = packContextEntriesBlob(pairs);
    return withScope((s) => {
      const blobMem = s.allocNonNullBytes(blob);
      const outPair = s.allocOutPair();
      const rc = exports.ctai_wasm_context_encode_canonical(
        schemaKind,
        schemaVersion,
        blobMem.ptr,
        blobMem.len,
        outPair.ptrSlot,
        outPair.lenSlot,
      );
      if (rc !== Status.OK) {
        throw new CtaiError(rc);
      }
      return s.takeOutBuffer(outPair);
    });
  }

  function resolveCanonicalContextAad(expectedCtx) {
    if (expectedCtx instanceof ExpectedContext) {
      return encodeCanonicalContextPairs(
        expectedCtx[CTX_ENTRIES](),
        expectedCtx.schemaKind,
        expectedCtx.schemaVersion,
      );
    }
    if (expectedCtx instanceof Uint8Array) {
      return expectedCtx;
    }
    if (expectedCtx instanceof ArrayBuffer) {
      return new Uint8Array(expectedCtx);
    }
    throw new CtaiError(
      Status.INVALID_ARGUMENT,
      'expectedCtx must be an ExpectedContext or canonical CTAI-CTX-v1 Uint8Array',
    );
  }

  const GET_HANDLE = Symbol('ctai.handle');
  const CONSUME_HANDLE = Symbol('ctai.consumeHandle');

  function wrapHandle(handle, freeFn, constructFn) {
    try {
      return constructFn(handle);
    } catch (err) {
      if (handle !== 0) {
        freeFn(handle);
      }
      throw err;
    }
  }

  class ExpandedKemKey {
    #handle;
    #token;
    #suite;
    #epoch;

    constructor(handle, suite, epoch) {
      this.#handle = handle;
      this.#suite = suite;
      this.#epoch = epoch;
      this.#token = {};
      if (kemKeyRegistry) {
        kemKeyRegistry.register(this, handle, this.#token);
      }
    }

    get suite() {
      return this.#suite;
    }

    get epoch() {
      return this.#epoch;
    }

    [GET_HANDLE]() {
      return this.#handle;
    }

    /** Zeroizes and releases the underlying cached expanded KEM key. Idempotent. */
    close() {
      if (this.#handle !== 0) {
        if (kemKeyRegistry) {
          kemKeyRegistry.unregister(this.#token);
        }
        exports.ctai_wasm_kem_key_free(this.#handle);
        this.#handle = 0;
      }
    }

    [DISPOSE_SYMBOL]() {
      this.close();
    }
  }

  class PreparedSigKey {
    #handle;
    #token;
    #suite;
    #epoch;

    constructor(handle, suite, epoch) {
      this.#handle = handle;
      this.#suite = suite;
      this.#epoch = epoch;
      this.#token = {};
      if (sigKeyRegistry) {
        sigKeyRegistry.register(this, handle, this.#token);
      }
    }

    get suite() {
      return this.#suite;
    }

    get epoch() {
      return this.#epoch;
    }

    [GET_HANDLE]() {
      return this.#handle;
    }

    /** Zeroizes and releases the underlying cached prepared signing key. Idempotent. */
    close() {
      if (this.#handle !== 0) {
        if (sigKeyRegistry) {
          sigKeyRegistry.unregister(this.#token);
        }
        exports.ctai_wasm_sig_key_free(this.#handle);
        this.#handle = 0;
      }
    }

    [DISPOSE_SYMBOL]() {
      this.close();
    }
  }

  function requireKemKeyHandle(key, label) {
    if (!(key instanceof ExpandedKemKey)) {
      throw new CtaiError(
        Status.INVALID_ARGUMENT,
        `${label} must be an ExpandedKemKey created by this CTAI client`,
      );
    }
    const handle = key[GET_HANDLE]();
    if (handle === 0) {
      throw new CtaiError(Status.INVALID_ARGUMENT, `${label} is already closed`);
    }
    return handle;
  }

  function requireSigKeyHandle(key, label) {
    if (!(key instanceof PreparedSigKey)) {
      throw new CtaiError(
        Status.INVALID_ARGUMENT,
        `${label} must be a PreparedSigKey created by this CTAI client`,
      );
    }
    const handle = key[GET_HANDLE]();
    if (handle === 0) {
      throw new CtaiError(Status.INVALID_ARGUMENT, `${label} is already closed`);
    }
    return handle;
  }

  class StreamSealer {
    #handle;
    #token;

    constructor(handle) {
      this.#handle = handle;
      this.#token = {};
      if (sealerRegistry) {
        sealerRegistry.register(this, handle, this.#token);
      }
    }

    /**
     * Seals the next sequential plaintext chunk (`isFinal = true` on the terminal chunk).
     * Uses the reusable 64 KiB WASM scratch buffer when the chunk fits, avoiding per-chunk heap
     * allocations while unconditionally zeroizing the scratch buffer in `finally`.
     * @param {Uint8Array | ArrayBuffer | string} plaintext
     * @param {boolean} [isFinal=false]
     * @returns {Uint8Array}
     */
    sealChunk(plaintext, isFinal = false) {
      if (this.#handle === 0) {
        throw new CtaiError(Status.STREAM_STATE_VIOLATION, 'StreamSealer is already closed');
      }
      let ptTemp = null;
      try {
        let pt;
        if (typeof plaintext === 'string') {
          ptTemp = textEncoder.encode(plaintext);
          pt = ptTemp;
        } else {
          pt = toByteSlice(plaintext, 'plaintext');
        }

        const avail = scratchTotalLen - 8;
        if (hasScratch && pt.byteLength * 2 < avail) {
          const inPtr = pt.byteLength > 0 ? scratchBasePtr + 8 : 0;
          const outPtr = scratchBasePtr + 8 + pt.byteLength;
          const outCap = avail - pt.byteLength;
          let rc;
          try {
            if (pt.byteLength > 0) {
              new Uint8Array(memory.buffer, inPtr, pt.byteLength).set(pt);
            }
            rc = exports.ctai_wasm_stream_sealer_seal_chunk_into(
              this.#handle,
              inPtr,
              pt.byteLength,
              isFinal ? 1 : 0,
              outPtr,
              outCap,
              scratchBasePtr,
            );
            if (rc === Status.OK) {
              const written = new DataView(memory.buffer).getUint32(scratchBasePtr, true);
              return written > 0
                ? new Uint8Array(memory.buffer, outPtr, written).slice()
                : new Uint8Array(0);
            }
          } finally {
            wasmScratchZeroize();
          }
          if (rc !== Status.BUFFER_TOO_SMALL) {
            throw new CtaiError(rc);
          }
        }

        return withScope((s) => {
          const ptMem = s.allocBytes(pt);
          const outPair = s.allocOutPair();
          const rc = exports.ctai_wasm_stream_sealer_seal_chunk(
            this.#handle,
            ptMem.ptr,
            ptMem.len,
            isFinal ? 1 : 0,
            outPair.ptrSlot,
            outPair.lenSlot,
          );
          if (rc !== Status.OK) {
            throw new CtaiError(rc);
          }
          return s.takeOutBuffer(outPair);
        });
      } finally {
        if (ptTemp !== null) {
          ptTemp.fill(0);
        }
      }
    }

    /** Zeroizes and releases the underlying WASM StreamSealer state. Idempotent. */
    close() {
      if (this.#handle !== 0) {
        if (sealerRegistry) {
          sealerRegistry.unregister(this.#token);
        }
        exports.ctai_wasm_stream_sealer_free(this.#handle);
        this.#handle = 0;
      }
    }

    [DISPOSE_SYMBOL]() {
      this.close();
    }
  }

  class StreamOpener {
    #handle;
    #token;

    constructor(handle) {
      this.#handle = handle;
      this.#token = {};
      if (openerRegistry) {
        openerRegistry.register(this, handle, this.#token);
      }
    }

    /**
     * Authenticates and decrypts the next sequential chunk.
     * Uses the reusable 64 KiB WASM scratch buffer when the chunk fits, avoiding per-chunk heap
     * allocations while unconditionally zeroizing the scratch buffer in `finally`.
     * @param {Uint8Array} chunk
     * @returns {Uint8Array}
     */
    openChunk(chunk) {
      if (this.#handle === 0) {
        throw new CtaiError(Status.STREAM_STATE_VIOLATION, 'StreamOpener is already closed');
      }
      const chunkBytes = assertUint8Array(chunk, 'chunk');
      const avail = scratchTotalLen - 8;
      if (hasScratch && chunkBytes.byteLength <= avail) {
        const inPtr = chunkBytes.byteLength > 0 ? scratchBasePtr + 8 : 0;
        const outPtr = scratchBasePtr + 8 + chunkBytes.byteLength;
        const outCap = avail - chunkBytes.byteLength;
        let rc;
        try {
          if (chunkBytes.byteLength > 0) {
            new Uint8Array(memory.buffer, inPtr, chunkBytes.byteLength).set(chunkBytes);
          }
          rc = exports.ctai_wasm_stream_opener_open_chunk_into(
            this.#handle,
            inPtr,
            chunkBytes.byteLength,
            outCap > 0 ? outPtr : 0,
            outCap,
            scratchBasePtr,
          );
          if (rc === Status.OK) {
            const written = new DataView(memory.buffer).getUint32(scratchBasePtr, true);
            return written > 0
              ? new Uint8Array(memory.buffer, outPtr, written).slice()
              : new Uint8Array(0);
          }
        } finally {
          wasmScratchZeroize();
        }
        if (rc !== Status.BUFFER_TOO_SMALL) {
          throw new CtaiError(rc);
        }
      }

      return withScope((s) => {
        const chunkMem = s.allocBytes(chunkBytes);
        const outPair = s.allocOutPair();
        const rc = exports.ctai_wasm_stream_opener_open_chunk(
          this.#handle,
          chunkMem.ptr,
          chunkMem.len,
          outPair.ptrSlot,
          outPair.lenSlot,
        );
        if (rc !== Status.OK) {
          throw new CtaiError(rc);
        }
        return s.takeOutBuffer(outPair);
      });
    }

    /**
     * Confirms that the terminal `isFinal = true` chunk was authenticated.
     * Rejects truncated streams with `CtaiError(Status.STREAM_STATE_VIOLATION)`.
     */
    finish() {
      if (this.#handle === 0) {
        throw new CtaiError(Status.STREAM_STATE_VIOLATION, 'StreamOpener is already closed');
      }
      const rc = exports.ctai_wasm_stream_opener_finish(this.#handle);
      if (rc !== Status.OK) {
        throw new CtaiError(rc);
      }
    }

    /** Zeroizes and releases the underlying WASM StreamOpener state and bound seed. Idempotent. */
    close() {
      if (this.#handle !== 0) {
        if (openerRegistry) {
          openerRegistry.unregister(this.#token);
        }
        exports.ctai_wasm_stream_opener_free(this.#handle);
        this.#handle = 0;
      }
    }

    [DISPOSE_SYMBOL]() {
      this.close();
    }
  }

  class SessionPending {
    #handle;
    #token;

    constructor(handle) {
      this.#handle = handle;
      this.#token = {};
      if (sessionPendingRegistry) {
        sessionPendingRegistry.register(this, handle, this.#token);
      }
    }

    /**
     * Completes Flight 2 of a 1-RTT `0x05 SessionChannel` handshake by verifying the
     * responder's 88-byte `serverHello` and returning the active initiator `SessionChannel`.
     * Consumes this pending handle on success.
     * @param {Uint8Array} serverHello
     * @returns {SessionChannel}
     */
    finish(serverHello) {
      if (this.#handle === 0) {
        throw new CtaiError(
          Status.STREAM_STATE_VIOLATION,
          'SessionPending is already closed or finished',
        );
      }
      const serverHelloBytes = assertUint8Array(serverHello, 'serverHello');
      let chHandle = 0;
      try {
        chHandle = withScope((s) => {
          const helloMem = s.allocBytes(serverHelloBytes);
          const chHandleSlot = s.allocRaw(4);
          const rc = exports.ctai_wasm_session_finish_initiator(
            this.#handle,
            helloMem.ptr,
            helloMem.len,
            chHandleSlot,
          );
          if (rc !== Status.OK) {
            throw new CtaiError(rc);
          }
          return s.readU32(chHandleSlot);
        });
        if (sessionPendingRegistry) {
          sessionPendingRegistry.unregister(this.#token);
        }
        this.#handle = 0;
        const channel = new SessionChannel(chHandle);
        chHandle = 0;
        return channel;
      } catch (err) {
        if (chHandle !== 0) {
          exports.ctai_wasm_session_channel_free(chHandle);
        }
        throw err;
      }
    }

    /** Zeroizes and releases the half-open `SessionPending` handle. Idempotent. */
    close() {
      if (this.#handle !== 0) {
        if (sessionPendingRegistry) {
          sessionPendingRegistry.unregister(this.#token);
        }
        exports.ctai_wasm_session_pending_free(this.#handle);
        this.#handle = 0;
      }
    }

    [DISPOSE_SYMBOL]() {
      this.close();
    }
  }

  class SessionPendingRekey {
    #handle;
    #token;

    constructor(handle) {
      this.#handle = handle;
      this.#token = {};
      if (sessionPendingRekeyRegistry) {
        sessionPendingRekeyRegistry.register(this, handle, this.#token);
      }
    }

    [GET_HANDLE]() {
      return this.#handle;
    }

    [CONSUME_HANDLE]() {
      if (this.#handle !== 0) {
        if (sessionPendingRekeyRegistry) {
          sessionPendingRekeyRegistry.unregister(this.#token);
        }
        this.#handle = 0;
      }
    }

    /** Zeroizes and releases the unactivated `SessionPendingRekey` handle. Idempotent. */
    close() {
      if (this.#handle !== 0) {
        if (sessionPendingRekeyRegistry) {
          sessionPendingRekeyRegistry.unregister(this.#token);
        }
        exports.ctai_wasm_session_pending_rekey_free(this.#handle);
        this.#handle = 0;
      }
    }

    [DISPOSE_SYMBOL]() {
      this.close();
    }
  }

  class SessionChannel {
    #handle;
    #token;

    constructor(handle) {
      this.#handle = handle;
      this.#token = {};
      if (sessionChannelRegistry) {
        sessionChannelRegistry.register(this, handle, this.#token);
      }
    }

    /**
     * Configures the symmetric `Key Phase` rotation threshold (`64..=1_048_576` frames).
     * @param {number | bigint} limit
     */
    setKeyPhaseLimit(limit) {
      if (this.#handle === 0) {
        throw new CtaiError(Status.STREAM_STATE_VIOLATION, 'SessionChannel is already closed');
      }
      const limitU64 = assertU64BigInt(limit, 'limit');
      const rc = exports.ctai_wasm_session_set_key_phase_limit(this.#handle, limitU64);
      if (rc !== Status.OK) {
        throw new CtaiError(rc);
      }
    }

    /**
     * Returns the exact wire length in bytes produced when sealing `plaintextLen` bytes.
     * @param {number} plaintextLen
     * @returns {number}
     */
    frameWireLen(plaintextLen) {
      if (this.#handle === 0) {
        throw new CtaiError(Status.STREAM_STATE_VIOLATION, 'SessionChannel is already closed');
      }
      const ptLen = assertU32(plaintextLen, 'plaintextLen');
      return withScope((s) => {
        const wireLenSlot = s.allocRaw(4);
        const rc = exports.ctai_wasm_session_frame_wire_len(this.#handle, ptLen, wireLenSlot);
        if (rc !== Status.OK) {
          throw new CtaiError(rc);
        }
        return s.readU32(wireLenSlot);
      });
    }

    /**
     * Seals a frame and returns a newly allocated `Uint8Array`.
     * Uses the reusable 64 KiB WASM scratch buffer on the hot path (zero WASM heap allocs),
     * unconditionally zeroizing scratch in `finally`.
     * @param {Uint8Array | ArrayBuffer | string} plaintext
     * @returns {Uint8Array}
     */
    sealFrame(plaintext) {
      if (this.#handle === 0) {
        throw new CtaiError(Status.STREAM_STATE_VIOLATION, 'SessionChannel is already closed');
      }
      let ptTemp = null;
      try {
        let pt;
        if (typeof plaintext === 'string') {
          ptTemp = textEncoder.encode(plaintext);
          pt = ptTemp;
        } else {
          pt = toByteSlice(plaintext, 'plaintext');
        }

        let requiredLen = null;
        const avail = scratchTotalLen - 8;
        if (hasSessionScratch && pt.byteLength < avail) {
          const inPtr = pt.byteLength > 0 ? scratchBasePtr + 8 : 0;
          const outPtr = scratchBasePtr + 8 + pt.byteLength;
          const outCap = avail - pt.byteLength;
          let rc;
          try {
            if (pt.byteLength > 0) {
              new Uint8Array(memory.buffer, inPtr, pt.byteLength).set(pt);
            }
            rc = exports.ctai_wasm_session_seal_frame_into(
              this.#handle,
              inPtr,
              pt.byteLength,
              outCap > 0 ? outPtr : 0,
              outCap,
              scratchBasePtr,
            );
            const writtenOrReq = new DataView(memory.buffer).getUint32(scratchBasePtr, true);
            if (rc === Status.OK) {
              return writtenOrReq > 0
                ? new Uint8Array(memory.buffer, outPtr, writtenOrReq).slice()
                : new Uint8Array(0);
            }
            if (rc === Status.BUFFER_TOO_SMALL) {
              requiredLen = writtenOrReq;
            }
          } finally {
            wasmScratchZeroize();
          }
          if (rc !== Status.BUFFER_TOO_SMALL) {
            throw new CtaiError(rc);
          }
        }

        return withScope((s) => {
          const writtenSlot = s.allocRaw(4);
          let wireLen = requiredLen;
          if (wireLen === null) {
            const ptLen = assertU32(pt.byteLength, 'plaintext.byteLength');
            const lenRc = exports.ctai_wasm_session_frame_wire_len(
              this.#handle,
              ptLen,
              writtenSlot,
            );
            if (lenRc !== Status.OK) {
              throw new CtaiError(lenRc);
            }
            wireLen = s.readU32(writtenSlot);
          }
          const ptMem = s.allocBytes(pt);
          const outPtr = wireLen > 0 ? s.allocRaw(wireLen) : 0;
          const rc = exports.ctai_wasm_session_seal_frame_into(
            this.#handle,
            ptMem.ptr,
            ptMem.len,
            outPtr,
            wireLen,
            writtenSlot,
          );
          if (rc !== Status.OK) {
            throw new CtaiError(rc);
          }
          const written = s.readU32(writtenSlot);
          return written > 0
            ? new Uint8Array(memory.buffer, outPtr, written).slice()
            : new Uint8Array(0);
        });
      } finally {
        if (ptTemp !== null) {
          ptTemp.fill(0);
        }
      }
    }

    /**
     * Zero-allocation hot-path frame seal writing into caller-provided `outBuf`, returning the
     * number of bytes written. Throws `CtaiError(Status.BUFFER_TOO_SMALL)` without advancing
     * session state if `outBuf` is too small.
     * @param {Uint8Array | ArrayBuffer | string} plaintext
     * @param {Uint8Array} outBuf
     * @returns {number}
     */
    sealFrameInto(plaintext, outBuf) {
      if (this.#handle === 0) {
        throw new CtaiError(Status.STREAM_STATE_VIOLATION, 'SessionChannel is already closed');
      }
      const dst = assertUint8Array(outBuf, 'outBuf');
      let ptTemp = null;
      try {
        let pt;
        if (typeof plaintext === 'string') {
          ptTemp = textEncoder.encode(plaintext);
          pt = ptTemp;
        } else {
          pt = toByteSlice(plaintext, 'plaintext');
        }

        let requiredLen = null;
        const avail = scratchTotalLen - 8;
        if (hasSessionScratch && pt.byteLength < avail) {
          const inPtr = pt.byteLength > 0 ? scratchBasePtr + 8 : 0;
          const outPtr = scratchBasePtr + 8 + pt.byteLength;
          const scratchCap = avail - pt.byteLength;
          const effectiveCap = Math.min(dst.byteLength, scratchCap);
          let rc;
          let writtenOrReq = 0;
          try {
            if (pt.byteLength > 0) {
              new Uint8Array(memory.buffer, inPtr, pt.byteLength).set(pt);
            }
            rc = exports.ctai_wasm_session_seal_frame_into(
              this.#handle,
              inPtr,
              pt.byteLength,
              effectiveCap > 0 ? outPtr : 0,
              effectiveCap,
              scratchBasePtr,
            );
            writtenOrReq = new DataView(memory.buffer).getUint32(scratchBasePtr, true);
            if (rc === Status.OK) {
              if (writtenOrReq > 0) {
                dst.set(new Uint8Array(memory.buffer, outPtr, writtenOrReq), 0);
              }
              return writtenOrReq;
            }
          } finally {
            wasmScratchZeroize();
          }
          if (rc === Status.BUFFER_TOO_SMALL) {
            if (dst.byteLength < writtenOrReq) {
              throw new CtaiError(
                Status.BUFFER_TOO_SMALL,
                `outBuf requires ${writtenOrReq} bytes (got ${dst.byteLength})`,
              );
            }
            requiredLen = writtenOrReq;
          } else {
            throw new CtaiError(rc);
          }
        }

        return withScope((s) => {
          const writtenSlot = s.allocRaw(4);
          let wireLen = requiredLen;
          if (wireLen === null) {
            const ptLen = assertU32(pt.byteLength, 'plaintext.byteLength');
            const lenRc = exports.ctai_wasm_session_frame_wire_len(
              this.#handle,
              ptLen,
              writtenSlot,
            );
            if (lenRc !== Status.OK) {
              throw new CtaiError(lenRc);
            }
            wireLen = s.readU32(writtenSlot);
          }
          if (dst.byteLength < wireLen) {
            throw new CtaiError(
              Status.BUFFER_TOO_SMALL,
              `outBuf requires ${wireLen} bytes (got ${dst.byteLength})`,
            );
          }
          const ptMem = s.allocBytes(pt);
          const outPtr = wireLen > 0 ? s.allocRaw(wireLen) : 0;
          const rc = exports.ctai_wasm_session_seal_frame_into(
            this.#handle,
            ptMem.ptr,
            ptMem.len,
            outPtr,
            wireLen,
            writtenSlot,
          );
          if (rc !== Status.OK) {
            throw new CtaiError(rc);
          }
          const written = s.readU32(writtenSlot);
          if (written > 0) {
            dst.set(new Uint8Array(memory.buffer, outPtr, written), 0);
          }
          return written;
        });
      } finally {
        if (ptTemp !== null) {
          ptTemp.fill(0);
        }
      }
    }

    /**
     * Authenticates and decrypts an incoming frame, returning a newly allocated `Uint8Array`.
     * Uses the reusable 64 KiB WASM scratch buffer on the hot path (zero WASM heap allocs),
     * unconditionally zeroizing scratch in `finally`.
     * @param {Uint8Array} frame
     * @returns {Uint8Array}
     */
    openFrame(frame) {
      if (this.#handle === 0) {
        throw new CtaiError(Status.STREAM_STATE_VIOLATION, 'SessionChannel is already closed');
      }
      const frameBytes = assertUint8Array(frame, 'frame');
      let neededLen = null;
      const avail = scratchTotalLen - 8;
      if (hasSessionScratch && frameBytes.byteLength <= avail) {
        const inPtr = frameBytes.byteLength > 0 ? scratchBasePtr + 8 : 0;
        const outPtr = scratchBasePtr + 8 + frameBytes.byteLength;
        const outCap = avail - frameBytes.byteLength;
        let rc;
        try {
          if (frameBytes.byteLength > 0) {
            new Uint8Array(memory.buffer, inPtr, frameBytes.byteLength).set(frameBytes);
          }
          rc = exports.ctai_wasm_session_open_frame_into(
            this.#handle,
            inPtr,
            frameBytes.byteLength,
            outCap > 0 ? outPtr : 0,
            outCap,
            scratchBasePtr,
          );
          const writtenOrReq = new DataView(memory.buffer).getUint32(scratchBasePtr, true);
          if (rc === Status.OK) {
            return writtenOrReq > 0
              ? new Uint8Array(memory.buffer, outPtr, writtenOrReq).slice()
              : new Uint8Array(0);
          }
          if (rc === Status.BUFFER_TOO_SMALL) {
            neededLen = writtenOrReq;
          }
        } finally {
          wasmScratchZeroize();
        }
        if (rc !== Status.BUFFER_TOO_SMALL) {
          throw new CtaiError(rc);
        }
      }

      return withScope((s) => {
        const frameMem = s.allocBytes(frameBytes);
        const cap = neededLen !== null ? neededLen : frameBytes.byteLength;
        const outPtr = cap > 0 ? s.allocRaw(cap) : 0;
        const writtenSlot = s.allocRaw(4);
        const rc = exports.ctai_wasm_session_open_frame_into(
          this.#handle,
          frameMem.ptr,
          frameMem.len,
          outPtr,
          cap,
          writtenSlot,
        );
        if (rc !== Status.OK) {
          throw new CtaiError(rc);
        }
        const written = s.readU32(writtenSlot);
        return written > 0
          ? new Uint8Array(memory.buffer, outPtr, written).slice()
          : new Uint8Array(0);
      });
    }

    /**
     * Zero-allocation hot-path frame open authenticating and decrypting into caller-provided
     * `outBuf`, returning the number of plaintext bytes written. Throws
     * `CtaiError(Status.BUFFER_TOO_SMALL)` without mutating the replay window if `outBuf` is
     * too small.
     * @param {Uint8Array} frame
     * @param {Uint8Array} outBuf
     * @returns {number}
     */
    openFrameInto(frame, outBuf) {
      if (this.#handle === 0) {
        throw new CtaiError(Status.STREAM_STATE_VIOLATION, 'SessionChannel is already closed');
      }
      const frameBytes = assertUint8Array(frame, 'frame');
      const dst = assertUint8Array(outBuf, 'outBuf');
      let neededLen = null;
      const avail = scratchTotalLen - 8;
      if (hasSessionScratch && frameBytes.byteLength <= avail) {
        const inPtr = frameBytes.byteLength > 0 ? scratchBasePtr + 8 : 0;
        const outPtr = scratchBasePtr + 8 + frameBytes.byteLength;
        const scratchCap = avail - frameBytes.byteLength;
        const effectiveCap = Math.min(dst.byteLength, scratchCap);
        let rc;
        let writtenOrReq = 0;
        try {
          if (frameBytes.byteLength > 0) {
            new Uint8Array(memory.buffer, inPtr, frameBytes.byteLength).set(frameBytes);
          }
          rc = exports.ctai_wasm_session_open_frame_into(
            this.#handle,
            inPtr,
            frameBytes.byteLength,
            effectiveCap > 0 ? outPtr : 0,
            effectiveCap,
            scratchBasePtr,
          );
          writtenOrReq = new DataView(memory.buffer).getUint32(scratchBasePtr, true);
          if (rc === Status.OK) {
            if (writtenOrReq > 0) {
              dst.set(new Uint8Array(memory.buffer, outPtr, writtenOrReq), 0);
            }
            return writtenOrReq;
          }
        } finally {
          wasmScratchZeroize();
        }
        if (rc === Status.BUFFER_TOO_SMALL) {
          if (dst.byteLength < writtenOrReq) {
            throw new CtaiError(
              Status.BUFFER_TOO_SMALL,
              `outBuf requires ${writtenOrReq} bytes (got ${dst.byteLength})`,
            );
          }
          neededLen = writtenOrReq;
        } else {
          throw new CtaiError(rc);
        }
      }

      return withScope((s) => {
        const frameMem = s.allocBytes(frameBytes);
        const cap = neededLen !== null
          ? neededLen
          : Math.min(dst.byteLength, frameBytes.byteLength);
        const outPtr = cap > 0 ? s.allocRaw(cap) : 0;
        const writtenSlot = s.allocRaw(4);
        const rc = exports.ctai_wasm_session_open_frame_into(
          this.#handle,
          frameMem.ptr,
          frameMem.len,
          outPtr,
          cap,
          writtenSlot,
        );
        if (rc !== Status.OK) {
          throw new CtaiError(rc);
        }
        const written = s.readU32(writtenSlot);
        if (written > 0) {
          dst.set(new Uint8Array(memory.buffer, outPtr, written), 0);
        }
        return written;
      });
    }

    /**
     * Initiates an authenticated async Triple-Hedge PQ PCS rekey on an initiator channel.
     * @param {{ policy?: number, minEpoch?: number, requireSenderSignature?: boolean, peerEk: Uint8Array }} options
     * @returns {{ pendingRekey: SessionPendingRekey, rekeyWire: Uint8Array }}
     */
    initiatePqRekey(options) {
      if (this.#handle === 0) {
        throw new CtaiError(Status.STREAM_STATE_VIOLATION, 'SessionChannel is already closed');
      }
      if (!options || typeof options !== 'object') {
        throw new CtaiError(
          Status.INVALID_ARGUMENT,
          'initiatePqRekey(options) requires an options object',
        );
      }
      const policy = assertPolicy(options.policy ?? Policy.SOVEREIGN_MAX);
      const minEpoch = assertU32(options.minEpoch ?? 1, 'minEpoch');
      const reqSig = options.requireSenderSignature ? 1 : 0;
      const peerEk = assertUint8Array(options.peerEk, 'peerEk');

      return withScope((s) => {
        const ekMem = s.allocNonNullBytes(peerEk);
        const rekeyHandleSlot = s.allocRaw(4);
        const wirePair = s.allocOutPair();
        const rc = exports.ctai_wasm_session_initiate_pq_rekey(
          this.#handle,
          policy,
          minEpoch,
          reqSig,
          ekMem.ptr,
          ekMem.len,
          rekeyHandleSlot,
          wirePair.ptrSlot,
          wirePair.lenSlot,
        );
        if (rc !== Status.OK) {
          throw new CtaiError(rc);
        }
        let pendingHandle = s.readU32(rekeyHandleSlot);
        let pendingRekey = null;
        try {
          const rekeyWire = s.takeOutBuffer(wirePair);
          pendingRekey = new SessionPendingRekey(pendingHandle);
          pendingHandle = 0;
          return { pendingRekey, rekeyWire };
        } catch (err) {
          if (pendingRekey !== null) {
            pendingRekey.close();
          } else if (pendingHandle !== 0) {
            exports.ctai_wasm_session_pending_rekey_free(pendingHandle);
          }
          exports.ctai_wasm_session_cancel_pending_pq_rekey(this.#handle);
          s.freeOutPair(wirePair);
          throw err;
        }
      });
    }

    /**
     * Applies an authenticated PQ PCS rekey control frame on a responder channel using a cached
     * `ExpandedKemKey`.
     * @param {{ policy?: number, minEpoch?: number, requireSenderSignature?: boolean, ownKey: ExpandedKemKey, rekeyWire: Uint8Array }} options
     */
    applyPqRekeyExpanded(options) {
      if (this.#handle === 0) {
        throw new CtaiError(Status.STREAM_STATE_VIOLATION, 'SessionChannel is already closed');
      }
      if (!options || typeof options !== 'object') {
        throw new CtaiError(
          Status.INVALID_ARGUMENT,
          'applyPqRekeyExpanded(options) requires an options object',
        );
      }
      const policy = assertPolicy(options.policy ?? Policy.SOVEREIGN_MAX);
      const minEpoch = assertU32(options.minEpoch ?? 1, 'minEpoch');
      const reqSig = options.requireSenderSignature ? 1 : 0;
      const ownKeyHandle = requireKemKeyHandle(options.ownKey, 'ownKey');
      const rekeyWire = assertUint8Array(options.rekeyWire, 'rekeyWire');

      withScope((s) => {
        const wireMem = s.allocBytes(rekeyWire);
        const rc = exports.ctai_wasm_session_apply_pq_rekey_expanded(
          this.#handle,
          policy,
          minEpoch,
          reqSig,
          ownKeyHandle,
          wireMem.ptr,
          wireMem.len,
        );
        if (rc !== Status.OK) {
          throw new CtaiError(rc);
        }
      });
    }

    /**
     * Activates a previously prepared `SessionPendingRekey` on the initiator channel.
     * Consumes `pendingRekey` on success.
     * @param {SessionPendingRekey} pendingRekey
     */
    activatePqRekey(pendingRekey) {
      if (this.#handle === 0) {
        throw new CtaiError(Status.STREAM_STATE_VIOLATION, 'SessionChannel is already closed');
      }
      if (!(pendingRekey instanceof SessionPendingRekey)) {
        throw new CtaiError(
          Status.INVALID_ARGUMENT,
          'pendingRekey must be a SessionPendingRekey created by this CTAI client',
        );
      }
      const pendingHandle = pendingRekey[GET_HANDLE]();
      if (pendingHandle === 0) {
        throw new CtaiError(
          Status.STREAM_STATE_VIOLATION,
          'SessionPendingRekey is already closed or activated',
        );
      }
      const rc = exports.ctai_wasm_session_activate_pq_rekey(this.#handle, pendingHandle);
      if (rc !== Status.OK) {
        throw new CtaiError(rc);
      }
      pendingRekey[CONSUME_HANDLE]();
    }

    /** Abandons an unactivated local PQ PCS rekey on the initiator channel. */
    cancelPendingPqRekey() {
      if (this.#handle === 0) {
        throw new CtaiError(Status.STREAM_STATE_VIOLATION, 'SessionChannel is already closed');
      }
      const rc = exports.ctai_wasm_session_cancel_pending_pq_rekey(this.#handle);
      if (rc !== Status.OK) {
        throw new CtaiError(rc);
      }
    }

    /**
     * Returns live session metadata `(suiteId, pqRekeyEpoch, txPhaseGeneration, rxPhaseGeneration)`.
     * @returns {{ suiteId: number, pqRekeyEpoch: number, txPhaseGeneration: number, rxPhaseGeneration: number }}
     */
    info() {
      if (this.#handle === 0) {
        throw new CtaiError(Status.STREAM_STATE_VIOLATION, 'SessionChannel is already closed');
      }
      return withScope((s) => {
        const outBuf = s.allocRaw(24);
        const suitePtr = outBuf;
        const epochPtr = outBuf + 4;
        const txGenPtr = outBuf + 8;
        const rxGenPtr = outBuf + 16;
        const rc = exports.ctai_wasm_session_info(
          this.#handle,
          suitePtr,
          epochPtr,
          txGenPtr,
          rxGenPtr,
        );
        if (rc !== Status.OK) {
          throw new CtaiError(rc);
        }
        const dv = new DataView(memory.buffer);
        return {
          suiteId: dv.getUint32(suitePtr, true),
          pqRekeyEpoch: dv.getUint32(epochPtr, true),
          txPhaseGeneration: Number(dv.getBigUint64(txGenPtr, true)),
          rxPhaseGeneration: Number(dv.getBigUint64(rxGenPtr, true)),
        };
      });
    }

    /** Zeroizes and releases the underlying WASM `SessionChannel`. Idempotent. */
    close() {
      if (this.#handle !== 0) {
        if (sessionChannelRegistry) {
          sessionChannelRegistry.unregister(this.#token);
        }
        exports.ctai_wasm_session_channel_free(this.#handle);
        this.#handle = 0;
      }
    }

    [DISPOSE_SYMBOL]() {
      this.close();
    }
  }

  class MerkleBatch {
    #handle;
    #token;

    constructor(handle) {
      this.#handle = handle;
      this.#token = {};
      if (merkleBatchRegistry) {
        merkleBatchRegistry.register(this, handle, this.#token);
      }
    }

    /**
     * Returns the canonical signed `0x07 MerkleBatchSigned` wire header.
     * @returns {Uint8Array}
     */
    headerWire() {
      if (this.#handle === 0) {
        throw new CtaiError(Status.INVALID_ARGUMENT, 'MerkleBatch is already closed');
      }
      return withScope((s) => {
        const outPair = s.allocOutPair();
        const rc = exports.ctai_wasm_merkle_batch_header(
          this.#handle,
          outPair.ptrSlot,
          outPair.lenSlot,
        );
        if (rc !== Status.OK) {
          throw new CtaiError(rc);
        }
        return s.takeOutBuffer(outPair);
      });
    }

    /**
     * Returns the number of signed messages in this batch (`1..=65,536`).
     * @returns {number}
     */
    leafCount() {
      if (this.#handle === 0) {
        throw new CtaiError(Status.INVALID_ARGUMENT, 'MerkleBatch is already closed');
      }
      return withScope((s) => {
        const countSlot = s.allocRaw(4);
        const rc = exports.ctai_wasm_merkle_batch_leaf_count(this.#handle, countSlot);
        if (rc !== Status.OK) {
          throw new CtaiError(rc);
        }
        return s.readU32(countSlot);
      });
    }

    /**
     * Extracts the canonical serialized blinded inclusion proof for leaf `index`.
     * @param {number} index
     * @returns {Uint8Array}
     */
    extractProof(index) {
      if (this.#handle === 0) {
        throw new CtaiError(Status.INVALID_ARGUMENT, 'MerkleBatch is already closed');
      }
      const leafIndex = assertU32(index, 'index');
      return withScope((s) => {
        const outPair = s.allocOutPair();
        const rc = exports.ctai_wasm_merkle_batch_extract_proof(
          this.#handle,
          leafIndex,
          outPair.ptrSlot,
          outPair.lenSlot,
        );
        if (rc !== Status.OK) {
          throw new CtaiError(rc);
        }
        return s.takeOutBuffer(outPair);
      });
    }

    /** Zeroizes and releases the underlying WASM `MerkleBatch` (including leaf blinds). Idempotent. */
    close() {
      if (this.#handle !== 0) {
        if (merkleBatchRegistry) {
          merkleBatchRegistry.unregister(this.#token);
        }
        exports.ctai_wasm_merkle_batch_free(this.#handle);
        this.#handle = 0;
      }
    }

    [DISPOSE_SYMBOL]() {
      this.close();
    }
  }

  class VerifiedMerkleRoot {
    #handle;
    #token;

    constructor(handle) {
      this.#handle = handle;
      this.#token = {};
      if (merkleRootRegistry) {
        merkleRootRegistry.register(this, handle, this.#token);
      }
    }

    /**
     * Verifies a single item's blinded RFC 9162 inclusion proof against this authenticated root.
     * Throws `CtaiError` on tamper, mismatch, or malformed proof.
     * @param {Uint8Array | ArrayBuffer | string} message
     * @param {Uint8Array} proofWire
     */
    verifyItemProof(message, proofWire) {
      if (this.#handle === 0) {
        throw new CtaiError(Status.INVALID_ARGUMENT, 'VerifiedMerkleRoot is already closed');
      }
      const proofBytes = assertUint8Array(proofWire, 'proofWire');
      withScope((s) => {
        const msg = s.toByteSlice(message, 'message');
        const msgMem = s.allocBytes(msg);
        const proofMem = s.allocBytes(proofBytes);
        const rc = exports.ctai_wasm_merkle_verify_item_proof(
          this.#handle,
          msgMem.ptr,
          msgMem.len,
          proofMem.ptr,
          proofMem.len,
        );
        if (rc !== Status.OK) {
          throw new CtaiError(rc);
        }
      });
    }

    /** Releases the underlying WASM `VerifiedMerkleRoot` handle. Idempotent. */
    close() {
      if (this.#handle !== 0) {
        if (merkleRootRegistry) {
          merkleRootRegistry.unregister(this.#token);
        }
        exports.ctai_wasm_merkle_verified_root_free(this.#handle);
        this.#handle = 0;
      }
    }

    [DISPOSE_SYMBOL]() {
      this.close();
    }
  }

  class AtomicStreamOpener {
    #handle;
    #token;

    constructor(handle) {
      this.#handle = handle;
      this.#token = {};
      if (atomicOpenerRegistry) {
        atomicOpenerRegistry.register(this, handle, this.#token);
      }
    }

    /**
     * Authenticates and stages the next sequential stream chunk without revealing plaintext.
     * Returns `true` when the authenticated chunk carried `is_final == 1`.
     * @param {Uint8Array} chunk
     * @returns {boolean}
     */
    pushChunk(chunk) {
      if (this.#handle === 0) {
        throw new CtaiError(
          Status.STREAM_STATE_VIOLATION,
          'AtomicStreamOpener is already closed',
        );
      }
      const chunkBytes = assertUint8Array(chunk, 'chunk');
      return withScope((s) => {
        const chunkMem = s.allocBytes(chunkBytes);
        const isFinalSlot = s.allocRaw(4);
        const rc = exports.ctai_wasm_atomic_stream_push_chunk(
          this.#handle,
          chunkMem.ptr,
          chunkMem.len,
          isFinalSlot,
        );
        if (rc !== Status.OK) {
          throw new CtaiError(rc);
        }
        return s.readU8(isFinalSlot) !== 0;
      });
    }

    /**
     * Verifies stream completion via linear `VerifiedStreamReceipt`, atomically commits
     * the staged memory sink, and returns the full authenticated plaintext.
     * Aborts and zeroizes staged bytes on truncated streams, prior errors, or double commit.
     * @returns {Uint8Array}
     */
    finishAndCommit() {
      if (this.#handle === 0) {
        throw new CtaiError(
          Status.STREAM_STATE_VIOLATION,
          'AtomicStreamOpener is already closed',
        );
      }
      return withScope((s) => {
        const outPair = s.allocOutPair();
        const rc = exports.ctai_wasm_atomic_stream_finish_and_commit(
          this.#handle,
          outPair.ptrSlot,
          outPair.lenSlot,
        );
        if (rc !== Status.OK) {
          throw new CtaiError(rc);
        }
        return s.takeOutBuffer(outPair);
      });
    }

    /** Aborts any uncommitted staged buffer (zeroizing memory) and frees the handle. Idempotent. */
    close() {
      if (this.#handle !== 0) {
        if (atomicOpenerRegistry) {
          atomicOpenerRegistry.unregister(this.#token);
        }
        exports.ctai_wasm_atomic_stream_opener_free(this.#handle);
        this.#handle = 0;
      }
    }

    [DISPOSE_SYMBOL]() {
      this.close();
    }
  }

  return Object.freeze({
    version,

    /**
     * Generates a fresh 64-byte KEM private seed and canonical wire `EncapsulationKey`.
     * @param {{ suite?: number, epoch?: number }} [options]
     */
    kemKeygen(options = {}) {
      const suite = assertSuite(options.suite ?? Suite.DEFAULT);
      const epoch = assertU32(options.epoch ?? 1, 'epoch');
      return withScope((s) => {
        const seedPtr = s.allocRaw(SEED_BYTES);
        const ekPair = s.allocOutPair();
        const rc = exports.ctai_wasm_kem_keygen(
          suite,
          epoch,
          seedPtr,
          ekPair.ptrSlot,
          ekPair.lenSlot,
        );
        if (rc !== Status.OK) {
          throw new CtaiError(rc);
        }
        /** @type {Uint8Array | null} */
        let seed = null;
        try {
          seed = s.readSeed64(seedPtr);
          const ek = s.takeOutBuffer(ekPair);
          return {
            seed,
            ek,
            suite,
            epoch,
            zeroize() {
              zeroize(seed);
            },
          };
        } catch (err) {
          if (seed !== null) {
            seed.fill(0);
          }
          s.freeOutPair(ekPair);
          throw err;
        }
      });
    },

    /**
     * Generates a fresh 64-byte signing private seed and canonical wire `VerifyingKey`.
     * @param {{ suite?: number, epoch?: number }} [options]
     */
    sigKeygen(options = {}) {
      const suite = assertSuite(options.suite ?? Suite.DEFAULT);
      const epoch = assertU32(options.epoch ?? 1, 'epoch');
      return withScope((s) => {
        const seedPtr = s.allocRaw(SEED_BYTES);
        const vkPair = s.allocOutPair();
        const rc = exports.ctai_wasm_sig_keygen(
          suite,
          epoch,
          seedPtr,
          vkPair.ptrSlot,
          vkPair.lenSlot,
        );
        if (rc !== Status.OK) {
          throw new CtaiError(rc);
        }
        /** @type {Uint8Array | null} */
        let seed = null;
        try {
          seed = s.readSeed64(seedPtr);
          const vk = s.takeOutBuffer(vkPair);
          return {
            seed,
            vk,
            suite,
            epoch,
            zeroize() {
              zeroize(seed);
            },
          };
        } catch (err) {
          if (seed !== null) {
            seed.fill(0);
          }
          s.freeOutPair(vkPair);
          throw err;
        }
      });
    },

    /**
     * Seals a `0x01 SingleRecip` envelope with optional inner `StE` sender signature.
     */
    seal(options) {
      if (!options || typeof options !== 'object') {
        throw new CtaiError(Status.INVALID_ARGUMENT, 'seal(options) requires an options object');
      }
      const suite = assertSuite(options.suite ?? Suite.DEFAULT);
      const policy = assertPolicy(options.policy ?? Policy.SOVEREIGN_MAX);
      const minEpoch = assertU32(options.minEpoch ?? 1, 'minEpoch');
      const reqSig = options.requireSenderSignature ? 1 : 0;
      const recipientEk = assertUint8Array(options.recipientEk, 'recipientEk');
      const senderSeed = options.senderSeed != null
        ? assertSeed64(options.senderSeed, 'senderSeed')
        : null;
      const senderEpoch = assertU32(options.senderEpoch ?? minEpoch, 'senderEpoch');

      return withScope((s) => {
        const pt = s.toByteSlice(options.plaintext, 'plaintext');
        const aad = s.toOptionalByteSlice(options.aad, 'aad');
        const ekMem = s.allocNonNullBytes(recipientEk);
        const seedMem = senderSeed ? s.allocBytes(senderSeed) : { ptr: 0, len: 0 };
        const ptMem = s.allocBytes(pt);
        const aadMem = s.allocBytes(aad);
        const outPair = s.allocOutPair();

        const rc = exports.ctai_wasm_seal(
          suite,
          policy,
          minEpoch,
          reqSig,
          ekMem.ptr,
          ekMem.len,
          seedMem.ptr,
          senderEpoch,
          ptMem.ptr,
          ptMem.len,
          aadMem.ptr,
          aadMem.len,
          outPair.ptrSlot,
          outPair.lenSlot,
        );
        if (rc !== Status.OK) {
          throw new CtaiError(rc);
        }
        return s.takeOutBuffer(outPair);
      });
    },

    /**
     * Opens and authenticates a `0x01 SingleRecip` envelope.
     */
    open(options) {
      if (!options || typeof options !== 'object') {
        throw new CtaiError(Status.INVALID_ARGUMENT, 'open(options) requires an options object');
      }
      const suite = assertSuite(options.suite ?? Suite.DEFAULT);
      const policy = assertPolicy(options.policy ?? Policy.SOVEREIGN_MAX);
      const minEpoch = assertU32(options.minEpoch ?? 1, 'minEpoch');
      const reqSig = options.requireSenderSignature ? 1 : 0;
      const recipientSeed = assertSeed64(options.recipientSeed, 'recipientSeed');
      const recipientEpoch = assertU32(options.recipientEpoch ?? minEpoch, 'recipientEpoch');
      const expectedSenderVk = options.expectedSenderVk != null
        ? assertUint8Array(options.expectedSenderVk, 'expectedSenderVk')
        : null;
      const envelope = assertUint8Array(options.envelope, 'envelope');

      return withScope((s) => {
        const aad = s.toOptionalByteSlice(options.aad, 'aad');
        const seedMem = s.allocBytes(recipientSeed);
        const vkMem = expectedSenderVk
          ? s.allocNonNullBytes(expectedSenderVk)
          : { ptr: 0, len: 0 };
        const envMem = s.allocBytes(envelope);
        const aadMem = s.allocBytes(aad);
        const outPair = s.allocOutPair();

        const rc = exports.ctai_wasm_open(
          suite,
          policy,
          minEpoch,
          reqSig,
          seedMem.ptr,
          recipientEpoch,
          vkMem.ptr,
          vkMem.len,
          envMem.ptr,
          envMem.len,
          aadMem.ptr,
          aadMem.len,
          outPair.ptrSlot,
          outPair.lenSlot,
        );
        if (rc !== Status.OK) {
          throw new CtaiError(rc);
        }
        return s.takeOutBuffer(outPair);
      });
    },

    /**
     * Seals a `0x02 MultiRecip` broadcast envelope (`RoutingHint` or `Anonymous`).
     */
    multiSeal(options) {
      if (!options || typeof options !== 'object') {
        throw new CtaiError(Status.INVALID_ARGUMENT, 'multiSeal(options) requires an options object');
      }
      const suite = assertSuite(options.suite ?? Suite.DEFAULT);
      const policy = assertPolicy(options.policy ?? Policy.SOVEREIGN_MAX);
      const minEpoch = assertU32(options.minEpoch ?? 1, 'minEpoch');
      const reqSig = options.requireSenderSignature ? 1 : 0;
      const mode = assertU32(options.mode ?? RecipientMode.ANONYMOUS, 'mode');
      const packedEks = packRecipientEks(options.recipientEks);
      const senderSeed = options.senderSeed != null
        ? assertSeed64(options.senderSeed, 'senderSeed')
        : null;
      const senderEpoch = assertU32(options.senderEpoch ?? minEpoch, 'senderEpoch');

      return withScope((s) => {
        const pt = s.toByteSlice(options.plaintext, 'plaintext');
        const aad = s.toOptionalByteSlice(options.aad, 'aad');
        const packedMem = s.allocBytes(packedEks);
        const seedMem = senderSeed ? s.allocBytes(senderSeed) : { ptr: 0, len: 0 };
        const ptMem = s.allocBytes(pt);
        const aadMem = s.allocBytes(aad);
        const outPair = s.allocOutPair();

        const rc = exports.ctai_wasm_multi_seal(
          suite,
          policy,
          minEpoch,
          reqSig,
          packedMem.ptr,
          packedMem.len,
          mode,
          seedMem.ptr,
          senderEpoch,
          ptMem.ptr,
          ptMem.len,
          aadMem.ptr,
          aadMem.len,
          outPair.ptrSlot,
          outPair.lenSlot,
        );
        if (rc !== Status.OK) {
          throw new CtaiError(rc);
        }
        return s.takeOutBuffer(outPair);
      });
    },

    /**
     * Opens and authenticates a `0x02 MultiRecip` broadcast envelope.
     */
    multiOpen(options) {
      if (!options || typeof options !== 'object') {
        throw new CtaiError(Status.INVALID_ARGUMENT, 'multiOpen(options) requires an options object');
      }
      const suite = assertSuite(options.suite ?? Suite.DEFAULT);
      const policy = assertPolicy(options.policy ?? Policy.SOVEREIGN_MAX);
      const minEpoch = assertU32(options.minEpoch ?? 1, 'minEpoch');
      const reqSig = options.requireSenderSignature ? 1 : 0;
      const recipientSeed = assertSeed64(options.recipientSeed, 'recipientSeed');
      const recipientEpoch = assertU32(options.recipientEpoch ?? minEpoch, 'recipientEpoch');
      const expectedSenderVk = options.expectedSenderVk != null
        ? assertUint8Array(options.expectedSenderVk, 'expectedSenderVk')
        : null;
      const envelope = assertUint8Array(options.envelope, 'envelope');

      return withScope((s) => {
        const aad = s.toOptionalByteSlice(options.aad, 'aad');
        const seedMem = s.allocBytes(recipientSeed);
        const vkMem = expectedSenderVk
          ? s.allocNonNullBytes(expectedSenderVk)
          : { ptr: 0, len: 0 };
        const envMem = s.allocBytes(envelope);
        const aadMem = s.allocBytes(aad);
        const outPair = s.allocOutPair();

        const rc = exports.ctai_wasm_multi_open(
          suite,
          policy,
          minEpoch,
          reqSig,
          seedMem.ptr,
          recipientEpoch,
          vkMem.ptr,
          vkMem.len,
          envMem.ptr,
          envMem.len,
          aadMem.ptr,
          aadMem.len,
          outPair.ptrSlot,
          outPair.lenSlot,
        );
        if (rc !== Status.OK) {
          throw new CtaiError(rc);
        }
        return s.takeOutBuffer(outPair);
      });
    },

    /**
     * Creates a `0x03 Signed` attached (`detached = false`) or detached (`detached = true`) envelope.
     */
    sign(options) {
      if (!options || typeof options !== 'object') {
        throw new CtaiError(Status.INVALID_ARGUMENT, 'sign(options) requires an options object');
      }
      const suite = assertSuite(options.suite ?? Suite.DEFAULT);
      const policy = assertPolicy(options.policy ?? Policy.SOVEREIGN_MAX);
      const minEpoch = assertU32(options.minEpoch ?? 1, 'minEpoch');
      const senderSeed = assertSeed64(options.senderSeed, 'senderSeed');
      const senderEpoch = assertU32(options.senderEpoch ?? minEpoch, 'senderEpoch');
      const detached = options.detached ? 1 : 0;

      return withScope((s) => {
        const message = s.toByteSlice(options.message, 'message');
        const aad = s.toOptionalByteSlice(options.aad, 'aad');
        const seedMem = s.allocBytes(senderSeed);
        const msgMem = s.allocBytes(message);
        const aadMem = s.allocBytes(aad);
        const outPair = s.allocOutPair();

        const rc = exports.ctai_wasm_sign(
          suite,
          policy,
          minEpoch,
          seedMem.ptr,
          senderEpoch,
          msgMem.ptr,
          msgMem.len,
          aadMem.ptr,
          aadMem.len,
          detached,
          outPair.ptrSlot,
          outPair.lenSlot,
        );
        if (rc !== Status.OK) {
          throw new CtaiError(rc);
        }
        return s.takeOutBuffer(outPair);
      });
    },

    /**
     * Verifies a `0x03 Signed` attached or detached envelope.
     * Returns the inline payload for attached containers, or an empty `Uint8Array` for detached.
     */
    verify(options) {
      if (!options || typeof options !== 'object') {
        throw new CtaiError(Status.INVALID_ARGUMENT, 'verify(options) requires an options object');
      }
      const suite = assertSuite(options.suite ?? Suite.DEFAULT);
      const policy = assertPolicy(options.policy ?? Policy.SOVEREIGN_MAX);
      const minEpoch = assertU32(options.minEpoch ?? 1, 'minEpoch');
      const senderVk = assertUint8Array(options.senderVk, 'senderVk');
      const envelope = assertUint8Array(options.envelope, 'envelope');
      const hasDetached = options.detachedMessage !== undefined && options.detachedMessage !== null;

      return withScope((s) => {
        const detachedMsg = hasDetached
          ? s.toByteSlice(options.detachedMessage, 'detachedMessage')
          : new Uint8Array(0);
        const aad = s.toOptionalByteSlice(options.aad, 'aad');
        const vkMem = s.allocNonNullBytes(senderVk);
        const envMem = s.allocBytes(envelope);
        const detMem = hasDetached ? s.allocBytes(detachedMsg) : { ptr: 0, len: 0 };
        const aadMem = s.allocBytes(aad);
        const outPair = s.allocOutPair();

        const rc = exports.ctai_wasm_verify(
          suite,
          policy,
          minEpoch,
          vkMem.ptr,
          vkMem.len,
          envMem.ptr,
          envMem.len,
          detMem.ptr,
          detMem.len,
          hasDetached ? 1 : 0,
          aadMem.ptr,
          aadMem.len,
          outPair.ptrSlot,
          outPair.lenSlot,
        );
        if (rc !== Status.OK) {
          throw new CtaiError(rc);
        }
        return s.takeOutBuffer(outPair);
      });
    },

    /**
     * Starts a stateful `0x04 StreamChunk` sealer bound to `recipientEk` and `aad`.
     */
    createStreamSealer(options) {
      if (!options || typeof options !== 'object') {
        throw new CtaiError(
          Status.INVALID_ARGUMENT,
          'createStreamSealer(options) requires an options object',
        );
      }
      const suite = assertSuite(options.suite ?? Suite.DEFAULT);
      const policy = assertPolicy(options.policy ?? Policy.SOVEREIGN_MAX);
      const minEpoch = assertU32(options.minEpoch ?? 1, 'minEpoch');
      const reqSig = options.requireSenderSignature ? 1 : 0;
      const recipientEk = assertUint8Array(options.recipientEk, 'recipientEk');

      const handle = withScope((s) => {
        const aad = s.toOptionalByteSlice(options.aad, 'aad');
        const ekMem = s.allocNonNullBytes(recipientEk);
        const aadMem = s.allocBytes(aad);
        const statusSlot = s.allocRaw(4);
        const h = exports.ctai_wasm_stream_sealer_new(
          suite,
          policy,
          minEpoch,
          reqSig,
          ekMem.ptr,
          ekMem.len,
          aadMem.ptr,
          aadMem.len,
          statusSlot,
        ) >>> 0;
        if (h === 0) {
          throw new CtaiError(s.readI32(statusSlot));
        }
        return h;
      });
      return wrapHandle(
        handle,
        exports.ctai_wasm_stream_sealer_free,
        (h) => new StreamSealer(h),
      );
    },

    /**
     * Starts a stateful `0x04 StreamChunk` opener bound to `recipientSeed` and `aad`.
     */
    createStreamOpener(options) {
      if (!options || typeof options !== 'object') {
        throw new CtaiError(
          Status.INVALID_ARGUMENT,
          'createStreamOpener(options) requires an options object',
        );
      }
      const suite = assertSuite(options.suite ?? Suite.DEFAULT);
      const policy = assertPolicy(options.policy ?? Policy.SOVEREIGN_MAX);
      const minEpoch = assertU32(options.minEpoch ?? 1, 'minEpoch');
      const reqSig = options.requireSenderSignature ? 1 : 0;
      const recipientSeed = assertSeed64(options.recipientSeed, 'recipientSeed');
      const recipientEpoch = assertU32(options.recipientEpoch ?? minEpoch, 'recipientEpoch');

      const handle = withScope((s) => {
        const aad = s.toOptionalByteSlice(options.aad, 'aad');
        const seedMem = s.allocBytes(recipientSeed);
        const aadMem = s.allocBytes(aad);
        const statusSlot = s.allocRaw(4);
        const h = exports.ctai_wasm_stream_opener_new(
          suite,
          policy,
          minEpoch,
          reqSig,
          seedMem.ptr,
          recipientEpoch,
          aadMem.ptr,
          aadMem.len,
          statusSlot,
        ) >>> 0;
        if (h === 0) {
          throw new CtaiError(s.readI32(statusSlot));
        }
        return h;
      });
      return wrapHandle(
        handle,
        exports.ctai_wasm_stream_opener_free,
        (h) => new StreamOpener(h),
      );
    },

    /**
     * Expands a 64-byte KEM private seed once into a reusable `ExpandedKemKey` handle,
     * optionally caching public `FrodoKEM-1344` Matrix A (`cacheMatrixA: true` on `0x0102`,
     * `0x0112`, `0x0113`, and `0x0114`).
     */
    expandKemKey(options) {
      if (!options || typeof options !== 'object') {
        throw new CtaiError(
          Status.INVALID_ARGUMENT,
          'expandKemKey(options) requires an options object',
        );
      }
      const suite = assertSuite(options.suite ?? Suite.DEFAULT);
      const epoch = assertU32(options.epoch ?? 1, 'epoch');
      const seed = assertSeed64(options.seed, 'seed');
      const cacheMatrixA = Boolean(options.cacheMatrixA);

      const handle = withScope((s) => {
        const seedMem = s.allocBytes(seed);
        const handleSlot = s.allocRaw(4);
        const fn = cacheMatrixA
          ? exports.ctai_wasm_kem_key_expand_cached_matrix_a
          : exports.ctai_wasm_kem_key_expand;
        const rc = fn(suite, seedMem.ptr, epoch, handleSlot);
        if (rc !== Status.OK) {
          throw new CtaiError(rc);
        }
        return s.readU32(handleSlot);
      });
      return wrapHandle(
        handle,
        exports.ctai_wasm_kem_key_free,
        (h) => new ExpandedKemKey(h, suite, epoch),
      );
    },

    /**
     * Expands a 64-byte signing private seed once into a reusable `PreparedSigKey` handle.
     */
    prepareSigKey(options) {
      if (!options || typeof options !== 'object') {
        throw new CtaiError(
          Status.INVALID_ARGUMENT,
          'prepareSigKey(options) requires an options object',
        );
      }
      const suite = assertSuite(options.suite ?? Suite.DEFAULT);
      const epoch = assertU32(options.epoch ?? 1, 'epoch');
      const seed = assertSeed64(options.seed, 'seed');

      const handle = withScope((s) => {
        const seedMem = s.allocBytes(seed);
        const handleSlot = s.allocRaw(4);
        const rc = exports.ctai_wasm_sig_key_prepare(suite, seedMem.ptr, epoch, handleSlot);
        if (rc !== Status.OK) {
          throw new CtaiError(rc);
        }
        return s.readU32(handleSlot);
      });
      return wrapHandle(
        handle,
        exports.ctai_wasm_sig_key_free,
        (h) => new PreparedSigKey(h, suite, epoch),
      );
    },

    /**
     * Opens and authenticates a `0x01 SingleRecip` envelope using a cached `ExpandedKemKey`.
     */
    openExpanded(options) {
      if (!options || typeof options !== 'object') {
        throw new CtaiError(
          Status.INVALID_ARGUMENT,
          'openExpanded(options) requires an options object',
        );
      }
      const keyHandle = requireKemKeyHandle(options.recipientKey, 'recipientKey');
      const policy = assertPolicy(options.policy ?? Policy.SOVEREIGN_MAX);
      const minEpoch = assertU32(options.minEpoch ?? 1, 'minEpoch');
      const reqSig = options.requireSenderSignature ? 1 : 0;
      const expectedSenderVk = options.expectedSenderVk != null
        ? assertUint8Array(options.expectedSenderVk, 'expectedSenderVk')
        : null;
      const envelope = assertUint8Array(options.envelope, 'envelope');

      return withScope((s) => {
        const aad = s.toOptionalByteSlice(options.aad, 'aad');
        const vkMem = expectedSenderVk
          ? s.allocNonNullBytes(expectedSenderVk)
          : { ptr: 0, len: 0 };
        const envMem = s.allocBytes(envelope);
        const aadMem = s.allocBytes(aad);
        const outPair = s.allocOutPair();

        const rc = exports.ctai_wasm_open_expanded(
          keyHandle,
          policy,
          minEpoch,
          reqSig,
          vkMem.ptr,
          vkMem.len,
          envMem.ptr,
          envMem.len,
          aadMem.ptr,
          aadMem.len,
          outPair.ptrSlot,
          outPair.lenSlot,
        );
        if (rc !== Status.OK) {
          throw new CtaiError(rc);
        }
        return s.takeOutBuffer(outPair);
      });
    },

    /**
     * Opens and authenticates a `0x02 MultiRecip` envelope using a cached `ExpandedKemKey`.
     */
    multiOpenExpanded(options) {
      if (!options || typeof options !== 'object') {
        throw new CtaiError(
          Status.INVALID_ARGUMENT,
          'multiOpenExpanded(options) requires an options object',
        );
      }
      const keyHandle = requireKemKeyHandle(options.recipientKey, 'recipientKey');
      const policy = assertPolicy(options.policy ?? Policy.SOVEREIGN_MAX);
      const minEpoch = assertU32(options.minEpoch ?? 1, 'minEpoch');
      const reqSig = options.requireSenderSignature ? 1 : 0;
      const expectedSenderVk = options.expectedSenderVk != null
        ? assertUint8Array(options.expectedSenderVk, 'expectedSenderVk')
        : null;
      const envelope = assertUint8Array(options.envelope, 'envelope');

      return withScope((s) => {
        const aad = s.toOptionalByteSlice(options.aad, 'aad');
        const vkMem = expectedSenderVk
          ? s.allocNonNullBytes(expectedSenderVk)
          : { ptr: 0, len: 0 };
        const envMem = s.allocBytes(envelope);
        const aadMem = s.allocBytes(aad);
        const outPair = s.allocOutPair();

        const rc = exports.ctai_wasm_multi_open_expanded(
          keyHandle,
          policy,
          minEpoch,
          reqSig,
          vkMem.ptr,
          vkMem.len,
          envMem.ptr,
          envMem.len,
          aadMem.ptr,
          aadMem.len,
          outPair.ptrSlot,
          outPair.lenSlot,
        );
        if (rc !== Status.OK) {
          throw new CtaiError(rc);
        }
        return s.takeOutBuffer(outPair);
      });
    },

    /**
     * Starts a stateful `0x04 StreamChunk` opener backed by a cached `ExpandedKemKey`.
     * The returned `StreamOpener` retains an internal strong reference so `recipientKey.close()`
     * may safely be called before or during streaming.
     */
    streamOpenerNewExpanded(options) {
      if (!options || typeof options !== 'object') {
        throw new CtaiError(
          Status.INVALID_ARGUMENT,
          'streamOpenerNewExpanded(options) requires an options object',
        );
      }
      const keyHandle = requireKemKeyHandle(options.recipientKey, 'recipientKey');
      const policy = assertPolicy(options.policy ?? Policy.SOVEREIGN_MAX);
      const minEpoch = assertU32(options.minEpoch ?? 1, 'minEpoch');
      const reqSig = options.requireSenderSignature ? 1 : 0;

      const handle = withScope((s) => {
        const aad = s.toOptionalByteSlice(options.aad, 'aad');
        const aadMem = s.allocBytes(aad);
        const handleSlot = s.allocRaw(4);
        const rc = exports.ctai_wasm_stream_opener_new_expanded(
          keyHandle,
          policy,
          minEpoch,
          reqSig,
          aadMem.ptr,
          aadMem.len,
          handleSlot,
        );
        if (rc !== Status.OK) {
          throw new CtaiError(rc);
        }
        return s.readU32(handleSlot);
      });
      return wrapHandle(
        handle,
        exports.ctai_wasm_stream_opener_free,
        (h) => new StreamOpener(h),
      );
    },

    /**
     * Seals a signed (`StE`) `0x01 SingleRecip` envelope using a cached `PreparedSigKey`.
     */
    sealPrepared(options) {
      if (!options || typeof options !== 'object') {
        throw new CtaiError(
          Status.INVALID_ARGUMENT,
          'sealPrepared(options) requires an options object',
        );
      }
      const sigHandle = requireSigKeyHandle(options.senderKey, 'senderKey');
      const policy = assertPolicy(options.policy ?? Policy.SOVEREIGN_MAX);
      const minEpoch = assertU32(options.minEpoch ?? 1, 'minEpoch');
      const reqSig = options.requireSenderSignature ? 1 : 0;
      const recipientEk = assertUint8Array(options.recipientEk, 'recipientEk');

      return withScope((s) => {
        const pt = s.toByteSlice(options.plaintext, 'plaintext');
        const aad = s.toOptionalByteSlice(options.aad, 'aad');
        const ekMem = s.allocNonNullBytes(recipientEk);
        const ptMem = s.allocBytes(pt);
        const aadMem = s.allocBytes(aad);
        const outPair = s.allocOutPair();

        const rc = exports.ctai_wasm_seal_prepared(
          sigHandle,
          policy,
          minEpoch,
          reqSig,
          ekMem.ptr,
          ekMem.len,
          ptMem.ptr,
          ptMem.len,
          aadMem.ptr,
          aadMem.len,
          outPair.ptrSlot,
          outPair.lenSlot,
        );
        if (rc !== Status.OK) {
          throw new CtaiError(rc);
        }
        return s.takeOutBuffer(outPair);
      });
    },

    /**
     * Seals a signed (`StE`) `0x02 MultiRecip` broadcast envelope (`RoutingHint` or `Anonymous`)
     * using a cached `PreparedSigKey`.
     */
    multiSealPrepared(options) {
      if (!options || typeof options !== 'object') {
        throw new CtaiError(
          Status.INVALID_ARGUMENT,
          'multiSealPrepared(options) requires an options object',
        );
      }
      const sigHandle = requireSigKeyHandle(options.senderKey, 'senderKey');
      const policy = assertPolicy(options.policy ?? Policy.SOVEREIGN_MAX);
      const minEpoch = assertU32(options.minEpoch ?? 1, 'minEpoch');
      const reqSig = options.requireSenderSignature ? 1 : 0;
      const mode = assertU32(options.mode ?? RecipientMode.ANONYMOUS, 'mode');
      const packedEks = packRecipientEks(options.recipientEks);

      return withScope((s) => {
        const pt = s.toByteSlice(options.plaintext, 'plaintext');
        const aad = s.toOptionalByteSlice(options.aad, 'aad');
        const packedMem = s.allocBytes(packedEks);
        const ptMem = s.allocBytes(pt);
        const aadMem = s.allocBytes(aad);
        const outPair = s.allocOutPair();

        const rc = exports.ctai_wasm_multi_seal_prepared(
          sigHandle,
          policy,
          minEpoch,
          reqSig,
          packedMem.ptr,
          packedMem.len,
          mode,
          ptMem.ptr,
          ptMem.len,
          aadMem.ptr,
          aadMem.len,
          outPair.ptrSlot,
          outPair.lenSlot,
        );
        if (rc !== Status.OK) {
          throw new CtaiError(rc);
        }
        return s.takeOutBuffer(outPair);
      });
    },

    /**
     * Creates a `0x03 Signed` attached or detached envelope using a cached `PreparedSigKey`.
     */
    signPrepared(options) {
      if (!options || typeof options !== 'object') {
        throw new CtaiError(
          Status.INVALID_ARGUMENT,
          'signPrepared(options) requires an options object',
        );
      }
      const sigHandle = requireSigKeyHandle(options.senderKey, 'senderKey');
      const policy = assertPolicy(options.policy ?? Policy.SOVEREIGN_MAX);
      const minEpoch = assertU32(options.minEpoch ?? 1, 'minEpoch');
      const reqSig = options.requireSenderSignature ? 1 : 0;
      const detached = options.detached ? 1 : 0;

      return withScope((s) => {
        const message = s.toByteSlice(options.message, 'message');
        const aad = s.toOptionalByteSlice(options.aad, 'aad');
        const msgMem = s.allocBytes(message);
        const aadMem = s.allocBytes(aad);
        const outPair = s.allocOutPair();

        const rc = exports.ctai_wasm_sign_prepared(
          sigHandle,
          policy,
          minEpoch,
          reqSig,
          msgMem.ptr,
          msgMem.len,
          aadMem.ptr,
          aadMem.len,
          detached,
          outPair.ptrSlot,
          outPair.lenSlot,
        );
        if (rc !== Status.OK) {
          throw new CtaiError(rc);
        }
        return s.takeOutBuffer(outPair);
      });
    },

    /**
     * Parses unauthenticated cleartext metadata from a `CTAI-PQ-ENV v1` envelope header.
     * @param {Uint8Array} envelope
     * @returns {{ suite: number, envelopeType: number, flags: number, keyEpoch: number }}
     */
    inspectHeader(envelope) {
      const envBytes = assertUint8Array(envelope, 'envelope');
      return withScope((s) => {
        const envMem = s.allocBytes(envBytes);
        const outBuf = s.allocRaw(12);
        const suitePtr = outBuf;
        const typePtr = outBuf + 2;
        const flagsPtr = outBuf + 4;
        const epochPtr = outBuf + 8;

        const rc = exports.ctai_wasm_inspect_header(
          envMem.ptr,
          envMem.len,
          suitePtr,
          typePtr,
          flagsPtr,
          epochPtr,
        );
        if (rc !== Status.OK) {
          throw new CtaiError(rc);
        }
        return {
          suite: s.readU16(suitePtr),
          envelopeType: s.readU8(typePtr),
          flags: s.readU16(flagsPtr),
          keyEpoch: s.readU32(epochPtr),
        };
      });
    },

    /**
     * Initiates Flight 1 of a 2-flight 1-RTT `0x05 SessionChannel` handshake to `responderEk`.
     */
    sessionInitiate(options) {
      if (!options || typeof options !== 'object') {
        throw new CtaiError(
          Status.INVALID_ARGUMENT,
          'sessionInitiate(options) requires an options object',
        );
      }
      const suite = resolveSuiteOption(options, Suite.DEFAULT);
      const policy = assertPolicy(options.policy ?? Policy.SOVEREIGN_MAX);
      const minEpoch = assertU32(options.minEpoch ?? 1, 'minEpoch');
      const reqSig = options.requireSenderSignature ? 1 : 0;
      const responderEk = assertUint8Array(options.responderEk, 'responderEk');

      return withScope((s) => {
        const aad = s.toOptionalByteSlice(options.aad, 'aad');
        const ekMem = s.allocNonNullBytes(responderEk);
        const aadMem = s.allocBytes(aad);
        const pendingHandleSlot = s.allocRaw(4);
        const helloPair = s.allocOutPair();

        const rc = exports.ctai_wasm_session_initiate(
          suite,
          policy,
          minEpoch,
          reqSig,
          ekMem.ptr,
          ekMem.len,
          aadMem.ptr,
          aadMem.len,
          pendingHandleSlot,
          helloPair.ptrSlot,
          helloPair.lenSlot,
        );
        if (rc !== Status.OK) {
          throw new CtaiError(rc);
        }
        let pendingHandle = s.readU32(pendingHandleSlot);
        let pending = null;
        try {
          const clientHello = s.takeOutBuffer(helloPair);
          pending = new SessionPending(pendingHandle);
          pendingHandle = 0;
          return { pending, clientHello };
        } catch (err) {
          if (pending !== null) {
            pending.close();
          } else if (pendingHandle !== 0) {
            exports.ctai_wasm_session_pending_free(pendingHandle);
          }
          s.freeOutPair(helloPair);
          throw err;
        }
      });
    },

    /**
     * Accepts Flight 1 (`clientHello`) of a 1-RTT `0x05 SessionChannel` handshake using a cached
     * `ExpandedKemKey`, returning `{ channel, serverHello }`.
     */
    sessionAcceptExpanded(options) {
      if (!options || typeof options !== 'object') {
        throw new CtaiError(
          Status.INVALID_ARGUMENT,
          'sessionAcceptExpanded(options) requires an options object',
        );
      }
      const responderKeyHandle = requireKemKeyHandle(options.responderKey, 'responderKey');
      const suite = resolveSuiteOption(options, options.responderKey.suite);
      const policy = assertPolicy(options.policy ?? Policy.SOVEREIGN_MAX);
      const minEpoch = assertU32(options.minEpoch ?? 1, 'minEpoch');
      const reqSig = options.requireSenderSignature ? 1 : 0;
      const clientHello = assertUint8Array(options.clientHello, 'clientHello');

      return withScope((s) => {
        const aad = s.toOptionalByteSlice(options.aad, 'aad');
        const helloMem = s.allocBytes(clientHello);
        const aadMem = s.allocBytes(aad);
        const chHandleSlot = s.allocRaw(4);
        const serverHelloPair = s.allocOutPair();

        const rc = exports.ctai_wasm_session_accept_expanded(
          suite,
          policy,
          minEpoch,
          reqSig,
          responderKeyHandle,
          helloMem.ptr,
          helloMem.len,
          aadMem.ptr,
          aadMem.len,
          chHandleSlot,
          serverHelloPair.ptrSlot,
          serverHelloPair.lenSlot,
        );
        if (rc !== Status.OK) {
          throw new CtaiError(rc);
        }
        let chHandle = s.readU32(chHandleSlot);
        let channel = null;
        try {
          const serverHello = s.takeOutBuffer(serverHelloPair);
          channel = new SessionChannel(chHandle);
          chHandle = 0;
          return { channel, serverHello };
        } catch (err) {
          if (channel !== null) {
            channel.close();
          } else if (chHandle !== 0) {
            exports.ctai_wasm_session_channel_free(chHandle);
          }
          s.freeOutPair(serverHelloPair);
          throw err;
        }
      });
    },

    /**
     * Signs `1..=65,536` messages (`<= 256 MiB` aggregate) in a single blinded RFC 9162
     * `0x07 MerkleBatchSigned` batch using a cached `PreparedSigKey`.
     */
    merkleSignBatchPrepared(options) {
      if (!options || typeof options !== 'object') {
        throw new CtaiError(
          Status.INVALID_ARGUMENT,
          'merkleSignBatchPrepared(options) requires an options object',
        );
      }
      const sigHandle = requireSigKeyHandle(options.signerKey, 'signerKey');
      const suite = resolveSuiteOption(options, options.signerKey.suite);
      const policy = assertPolicy(options.policy ?? Policy.SOVEREIGN_MAX);
      const minEpoch = assertU32(options.minEpoch ?? 1, 'minEpoch');
      const reqSig = options.requireSenderSignature ? 1 : 0;
      if (!Array.isArray(options.messages)) {
        throw new CtaiError(Status.INVALID_ARGUMENT, 'messages must be an array');
      }
      const count = options.messages.length;
      if (count === 0 || count > MAX_MERKLE_BATCH_ITEMS) {
        throw new CtaiError(
          Status.MALFORMED_HEADER,
          `messages must contain between 1 and ${MAX_MERKLE_BATCH_ITEMS} items (got ${count})`,
        );
      }

      const handle = withScope((s) => {
        /** @type {Uint8Array[]} */
        const slices = new Array(count);
        let totalBytes = 0;
        for (let i = 0; i < count; i += 1) {
          const item = s.toByteSlice(options.messages[i], `messages[${i}]`);
          totalBytes += item.byteLength;
          if (totalBytes > MAX_MERKLE_BATCH_AGGREGATE_BYTES) {
            throw new CtaiError(
              Status.INVALID_ARGUMENT,
              `aggregate batch leaf bytes exceed ${MAX_MERKLE_BATCH_AGGREGATE_BYTES}`,
            );
          }
          slices[i] = item;
        }

        const slabPtr = totalBytes > 0 ? s.allocRaw(totalBytes) : 0;
        const ptrsPtr = s.allocRaw(count * 4);
        const lensPtr = s.allocRaw(count * 4);
        const slabView = totalBytes > 0 ? new Uint8Array(memory.buffer, slabPtr, totalBytes) : null;
        const dv = new DataView(memory.buffer);
        let offset = 0;
        for (let i = 0; i < count; i += 1) {
          const item = slices[i];
          const len = item.byteLength;
          if (len > 0 && slabView !== null) {
            slabView.set(item, offset);
            dv.setUint32(ptrsPtr + i * 4, (slabPtr + offset) >>> 0, true);
            offset += len;
          } else {
            dv.setUint32(ptrsPtr + i * 4, 0, true);
          }
          dv.setUint32(lensPtr + i * 4, len >>> 0, true);
        }

        const aad = s.toOptionalByteSlice(options.aad, 'aad');
        const aadMem = s.allocBytes(aad);
        const batchHandleSlot = s.allocRaw(4);

        const rc = exports.ctai_wasm_merkle_sign_batch_prepared(
          suite,
          policy,
          minEpoch,
          reqSig,
          sigHandle,
          ptrsPtr,
          lensPtr,
          count,
          aadMem.ptr,
          aadMem.len,
          batchHandleSlot,
        );
        if (rc !== Status.OK) {
          throw new CtaiError(rc);
        }
        return s.readU32(batchHandleSlot);
      });
      return wrapHandle(
        handle,
        exports.ctai_wasm_merkle_batch_free,
        (h) => new MerkleBatch(h),
      );
    },

    /**
     * Authenticates a `0x07 MerkleBatchSigned` wire header ONCE against `senderVk` and returns a
     * reusable `VerifiedMerkleRoot` handle for `$O(\log_2 N)$` per-item proof verification.
     */
    merkleVerifyHeader(options) {
      if (!options || typeof options !== 'object') {
        throw new CtaiError(
          Status.INVALID_ARGUMENT,
          'merkleVerifyHeader(options) requires an options object',
        );
      }
      const suite = resolveSuiteOption(options, Suite.DEFAULT);
      const policy = assertPolicy(options.policy ?? Policy.SOVEREIGN_MAX);
      const minEpoch = assertU32(options.minEpoch ?? 1, 'minEpoch');
      const reqSig = options.requireSenderSignature ? 1 : 0;
      const senderVk = assertUint8Array(options.senderVk, 'senderVk');
      const headerWire = assertUint8Array(options.headerWire, 'headerWire');

      const handle = withScope((s) => {
        const aad = s.toOptionalByteSlice(options.aad, 'aad');
        const vkMem = s.allocNonNullBytes(senderVk);
        const hdrMem = s.allocBytes(headerWire);
        const aadMem = s.allocBytes(aad);
        const rootHandleSlot = s.allocRaw(4);

        const rc = exports.ctai_wasm_merkle_verify_header(
          suite,
          policy,
          minEpoch,
          reqSig,
          vkMem.ptr,
          vkMem.len,
          hdrMem.ptr,
          hdrMem.len,
          aadMem.ptr,
          aadMem.len,
          rootHandleSlot,
        );
        if (rc !== Status.OK) {
          throw new CtaiError(rc);
        }
        return s.readU32(rootHandleSlot);
      });
      return wrapHandle(
        handle,
        exports.ctai_wasm_merkle_verified_root_free,
        (h) => new VerifiedMerkleRoot(h),
      );
    },

    /**
     * Validates application context entries against a schema and encodes deterministic
     * canonical `CTAI-CTX-v1\0` AAD matching Rust `ExpectedContext::to_canonical_aad()`.
     */
    encodeCanonicalContext(entriesOrOptions, options) {
      if (entriesOrOptions instanceof ExpectedContext) {
        const schemaKind = options?.schemaKind !== undefined
          ? assertU32(options.schemaKind, 'schemaKind')
          : entriesOrOptions.schemaKind;
        const schemaVersion = options?.schemaVersion !== undefined
          ? assertU32(options.schemaVersion, 'schemaVersion')
          : entriesOrOptions.schemaVersion;
        return encodeCanonicalContextPairs(
          entriesOrOptions[CTX_ENTRIES](),
          schemaKind,
          schemaVersion,
        );
      }
      let rawEntries = entriesOrOptions;
      let opts = options;
      if (
        options === undefined &&
        entriesOrOptions !== null &&
        typeof entriesOrOptions === 'object' &&
        !(entriesOrOptions instanceof Map) &&
        !Array.isArray(entriesOrOptions) &&
        Object.prototype.hasOwnProperty.call(entriesOrOptions, 'entries') &&
        entriesOrOptions.entries !== null &&
        typeof entriesOrOptions.entries === 'object' &&
        !ArrayBuffer.isView(entriesOrOptions.entries) &&
        !(entriesOrOptions.entries instanceof ArrayBuffer)
      ) {
        rawEntries = entriesOrOptions.entries;
        opts = entriesOrOptions;
      }
      const schemaKind = assertU32(
        opts?.schemaKind ?? CTAI_CTX_SCHEMA_STANDARD_OBJECT_V1,
        'schemaKind',
      );
      const schemaVersion = assertU32(opts?.schemaVersion ?? 1, 'schemaVersion');
      const pairs = extractContextEntries(rawEntries);
      return encodeCanonicalContextPairs(pairs, schemaKind, schemaVersion);
    },

    /**
     * Seals a sender-authenticated `0x01 SingleRecip` object bound to canonical `CTAI-CTX-v1` AAD
     * using a cached `PreparedSigKey`, unconditionally enforcing mandatory sender signing.
     */
    sealAuthenticatedObjectPrepared(
      suiteOrOptions,
      recipientEkArg,
      senderPreparedKeyArg,
      plaintextArg,
      expectedCtxArg,
      policyArg,
    ) {
      let suite;
      let policy;
      let minEpoch;
      let recipientEk;
      let senderKey;
      let plaintextInput;
      let expectedCtx;
      if (typeof suiteOrOptions === 'number') {
        suite = assertSuite(suiteOrOptions);
        recipientEk = assertUint8Array(recipientEkArg, 'recipientEk');
        senderKey = senderPreparedKeyArg;
        plaintextInput = plaintextArg;
        expectedCtx = expectedCtxArg;
        ({ policy, minEpoch } = parsePolicyParam(policyArg));
      } else {
        if (!suiteOrOptions || typeof suiteOrOptions !== 'object') {
          throw new CtaiError(
            Status.INVALID_ARGUMENT,
            'sealAuthenticatedObjectPrepared requires (options) or (suiteId, recipientEk, senderPreparedKey, plaintext, expectedCtx, policy)',
          );
        }
        senderKey = suiteOrOptions.senderKey;
        suite = resolveSuiteOption(
          suiteOrOptions,
          senderKey instanceof PreparedSigKey ? senderKey.suite : Suite.DEFAULT,
        );
        policy = assertPolicy(suiteOrOptions.policy ?? Policy.SOVEREIGN_MAX);
        minEpoch = assertU32(suiteOrOptions.minEpoch ?? 1, 'minEpoch');
        recipientEk = assertUint8Array(suiteOrOptions.recipientEk, 'recipientEk');
        plaintextInput = suiteOrOptions.plaintext;
        expectedCtx = suiteOrOptions.expectedContext;
      }
      const sigHandle = requireSigKeyHandle(senderKey, 'senderKey');
      const ctxAad = resolveCanonicalContextAad(expectedCtx);

      return withScope((s) => {
        const pt = s.toByteSlice(plaintextInput, 'plaintext');
        const ekMem = s.allocNonNullBytes(recipientEk);
        const ptMem = s.allocBytes(pt);
        const ctxMem = s.allocNonNullBytes(ctxAad);
        const outPair = s.allocOutPair();

        const rc = exports.ctai_wasm_seal_authenticated_object_prepared(
          suite,
          policy,
          minEpoch,
          ekMem.ptr,
          ekMem.len,
          sigHandle,
          ptMem.ptr,
          ptMem.len,
          ctxMem.ptr,
          ctxMem.len,
          outPair.ptrSlot,
          outPair.lenSlot,
        );
        if (rc !== Status.OK) {
          throw new CtaiError(rc);
        }
        return s.takeOutBuffer(outPair);
      });
    },

    /**
     * Opens and authenticates a sender-signed `0x01 SingleRecip` object bound to canonical
     * `CTAI-CTX-v1` AAD using a cached `ExpandedKemKey`, rejecting unsigned downgrades.
     */
    openAuthenticatedObjectExpanded(
      suiteOrOptions,
      recipientExpandedKeyArg,
      expectedSenderVkArg,
      envelopeArg,
      expectedCtxArg,
      policyArg,
    ) {
      let suite;
      let policy;
      let minEpoch;
      let recipientKey;
      let expectedSenderVk;
      let envelope;
      let expectedCtx;
      if (typeof suiteOrOptions === 'number') {
        suite = assertSuite(suiteOrOptions);
        recipientKey = recipientExpandedKeyArg;
        expectedSenderVk = assertUint8Array(expectedSenderVkArg, 'expectedSenderVk');
        envelope = assertUint8Array(envelopeArg, 'envelope');
        expectedCtx = expectedCtxArg;
        ({ policy, minEpoch } = parsePolicyParam(policyArg));
      } else {
        if (!suiteOrOptions || typeof suiteOrOptions !== 'object') {
          throw new CtaiError(
            Status.INVALID_ARGUMENT,
            'openAuthenticatedObjectExpanded requires (options) or (suiteId, recipientExpandedKey, expectedSenderVk, envelope, expectedCtx, policy)',
          );
        }
        recipientKey = suiteOrOptions.recipientKey;
        suite = resolveSuiteOption(
          suiteOrOptions,
          recipientKey instanceof ExpandedKemKey ? recipientKey.suite : Suite.DEFAULT,
        );
        policy = assertPolicy(suiteOrOptions.policy ?? Policy.SOVEREIGN_MAX);
        minEpoch = assertU32(suiteOrOptions.minEpoch ?? 1, 'minEpoch');
        expectedSenderVk = assertUint8Array(suiteOrOptions.expectedSenderVk, 'expectedSenderVk');
        envelope = assertUint8Array(suiteOrOptions.envelope, 'envelope');
        expectedCtx = suiteOrOptions.expectedContext;
      }
      const keyHandle = requireKemKeyHandle(recipientKey, 'recipientKey');
      const ctxAad = resolveCanonicalContextAad(expectedCtx);

      return withScope((s) => {
        const vkMem = s.allocNonNullBytes(expectedSenderVk);
        const envMem = s.allocBytes(envelope);
        const ctxMem = s.allocNonNullBytes(ctxAad);
        const outPair = s.allocOutPair();

        const rc = exports.ctai_wasm_open_authenticated_object_expanded(
          suite,
          policy,
          minEpoch,
          keyHandle,
          vkMem.ptr,
          vkMem.len,
          envMem.ptr,
          envMem.len,
          ctxMem.ptr,
          ctxMem.len,
          outPair.ptrSlot,
          outPair.lenSlot,
        );
        if (rc !== Status.OK) {
          throw new CtaiError(rc);
        }
        return s.takeOutBuffer(outPair);
      });
    },

    /**
     * Opens a sender-signed `0x01 SingleRecip` object using a cached `ExpandedKemKey`, returning
     * both the verified plaintext and a third-party verifiable `SteNonRepudiationReceipt`.
     */
    openAuthenticatedObjectExpandedWithReceipt(
      suiteOrOptions,
      recipientExpandedKeyArg,
      expectedSenderVkArg,
      envelopeArg,
      expectedCtxArg,
      policyArg,
    ) {
      let suite;
      let policy;
      let minEpoch;
      let recipientKey;
      let expectedSenderVk;
      let envelope;
      let expectedCtx;
      if (typeof suiteOrOptions === 'number') {
        suite = assertSuite(suiteOrOptions);
        recipientKey = recipientExpandedKeyArg;
        expectedSenderVk = assertUint8Array(expectedSenderVkArg, 'expectedSenderVk');
        envelope = assertUint8Array(envelopeArg, 'envelope');
        expectedCtx = expectedCtxArg;
        ({ policy, minEpoch } = parsePolicyParam(policyArg));
      } else {
        if (!suiteOrOptions || typeof suiteOrOptions !== 'object') {
          throw new CtaiError(
            Status.INVALID_ARGUMENT,
            'openAuthenticatedObjectExpandedWithReceipt requires (options) or (suiteId, recipientExpandedKey, expectedSenderVk, envelope, expectedCtx, policy)',
          );
        }
        recipientKey = suiteOrOptions.recipientKey;
        suite = resolveSuiteOption(
          suiteOrOptions,
          recipientKey instanceof ExpandedKemKey ? recipientKey.suite : Suite.DEFAULT,
        );
        policy = assertPolicy(suiteOrOptions.policy ?? Policy.SOVEREIGN_MAX);
        minEpoch = assertU32(suiteOrOptions.minEpoch ?? 1, 'minEpoch');
        expectedSenderVk = assertUint8Array(suiteOrOptions.expectedSenderVk, 'expectedSenderVk');
        envelope = assertUint8Array(suiteOrOptions.envelope, 'envelope');
        expectedCtx = suiteOrOptions.expectedContext;
      }
      const keyHandle = requireKemKeyHandle(recipientKey, 'recipientKey');
      const ctxAad = resolveCanonicalContextAad(expectedCtx);

      return withScope((s) => {
        const vkMem = s.allocNonNullBytes(expectedSenderVk);
        const envMem = s.allocBytes(envelope);
        const ctxMem = s.allocNonNullBytes(ctxAad);
        const ptPair = s.allocOutPair();
        const rcptPair = s.allocOutPair();

        const rc = exports.ctai_wasm_open_authenticated_object_expanded_with_receipt(
          suite,
          policy,
          minEpoch,
          keyHandle,
          vkMem.ptr,
          vkMem.len,
          envMem.ptr,
          envMem.len,
          ctxMem.ptr,
          ctxMem.len,
          ptPair.ptrSlot,
          ptPair.lenSlot,
          rcptPair.ptrSlot,
          rcptPair.lenSlot,
        );
        if (rc !== Status.OK) {
          throw new CtaiError(rc);
        }
        /** @type {Uint8Array | null} */
        let plaintext = null;
        try {
          plaintext = s.takeOutBuffer(ptPair);
          const receipt = s.takeOutBuffer(rcptPair);
          return { plaintext, receipt };
        } catch (err) {
          if (plaintext !== null) {
            plaintext.fill(0);
          }
          s.freeOutPair(ptPair);
          s.freeOutPair(rcptPair);
          throw err;
        }
      });
    },

    /**
     * Verifies a third-party `SteNonRepudiationReceipt` over `(plaintext, expectedCtx)` bound to
     * BOTH the sender's public verifying key (`senderVk`) and the expected recipient's public
     * encapsulation key (`expectedRecipientEk`), requiring zero recipient private key material.
     */
    verifySteReceipt(
      suiteOrOptions,
      senderVkArg,
      expectedRecipientEkArg,
      plaintextArg,
      expectedCtxArg,
      receiptArg,
      policyArg,
    ) {
      let suite;
      let policy;
      let minEpoch;
      let senderVk;
      let expectedRecipientEk;
      let plaintextInput;
      let expectedCtx;
      let receipt;
      if (typeof suiteOrOptions === 'number') {
        suite = assertSuite(suiteOrOptions);
        senderVk = assertUint8Array(senderVkArg, 'senderVk');
        expectedRecipientEk = assertUint8Array(expectedRecipientEkArg, 'expectedRecipientEk');
        plaintextInput = plaintextArg;
        expectedCtx = expectedCtxArg;
        receipt = assertUint8Array(receiptArg, 'receipt');
        ({ policy, minEpoch } = parsePolicyParam(policyArg));
      } else {
        if (!suiteOrOptions || typeof suiteOrOptions !== 'object') {
          throw new CtaiError(
            Status.INVALID_ARGUMENT,
            'verifySteReceipt requires (options) or (suiteId, senderVk, expectedRecipientEk, plaintext, expectedCtx, receipt, policy)',
          );
        }
        suite = resolveSuiteOption(suiteOrOptions, Suite.DEFAULT);
        policy = assertPolicy(suiteOrOptions.policy ?? Policy.SOVEREIGN_MAX);
        minEpoch = assertU32(suiteOrOptions.minEpoch ?? 1, 'minEpoch');
        senderVk = assertUint8Array(suiteOrOptions.senderVk, 'senderVk');
        expectedRecipientEk = assertUint8Array(
          suiteOrOptions.expectedRecipientEk,
          'expectedRecipientEk',
        );
        plaintextInput = suiteOrOptions.plaintext;
        expectedCtx = suiteOrOptions.expectedContext;
        receipt = assertUint8Array(suiteOrOptions.receipt, 'receipt');
      }
      const ctxAad = resolveCanonicalContextAad(expectedCtx);

      withScope((s) => {
        const pt = s.toByteSlice(plaintextInput, 'plaintext');
        const vkMem = s.allocNonNullBytes(senderVk);
        const recipEkMem = s.allocNonNullBytes(expectedRecipientEk);
        const ptMem = s.allocBytes(pt);
        const ctxMem = s.allocNonNullBytes(ctxAad);
        const rcptMem = s.allocNonNullBytes(receipt);

        const rc = exports.ctai_wasm_verify_ste_receipt(
          suite,
          policy,
          minEpoch,
          vkMem.ptr,
          vkMem.len,
          recipEkMem.ptr,
          recipEkMem.len,
          ptMem.ptr,
          ptMem.len,
          ctxMem.ptr,
          ctxMem.len,
          rcptMem.ptr,
          rcptMem.len,
        );
        if (rc !== Status.OK) {
          throw new CtaiError(rc);
        }
      });
    },

    /**
     * Fault-hardened verifier for `0x03 Signed` attached or detached containers executing
     * double-checked signature verification (`verify_signed_envelope_fault_hardened`).
     */
    verifySignedFaultHardened(
      suiteOrOptions,
      senderVkArg,
      envelopeArg,
      aadArg,
      policyArg,
      detachedPayloadArg = null,
    ) {
      let suite;
      let policy;
      let minEpoch;
      let senderVk;
      let envelope;
      let aadInput;
      let detachedInput;
      if (typeof suiteOrOptions === 'number') {
        suite = assertSuite(suiteOrOptions);
        senderVk = assertUint8Array(senderVkArg, 'senderVk');
        envelope = assertUint8Array(envelopeArg, 'envelope');
        aadInput = aadArg;
        ({ policy, minEpoch } = parsePolicyParam(policyArg));
        detachedInput = detachedPayloadArg;
      } else {
        if (!suiteOrOptions || typeof suiteOrOptions !== 'object') {
          throw new CtaiError(
            Status.INVALID_ARGUMENT,
            'verifySignedFaultHardened requires (options) or (suiteId, senderVk, envelope, aad, policy, detachedPayload?)',
          );
        }
        suite = resolveSuiteOption(suiteOrOptions, Suite.DEFAULT);
        policy = assertPolicy(suiteOrOptions.policy ?? Policy.SOVEREIGN_MAX);
        minEpoch = assertU32(suiteOrOptions.minEpoch ?? 1, 'minEpoch');
        senderVk = assertUint8Array(suiteOrOptions.senderVk, 'senderVk');
        envelope = assertUint8Array(suiteOrOptions.envelope, 'envelope');
        aadInput = suiteOrOptions.aad;
        detachedInput = suiteOrOptions.detachedMessage ?? null;
      }
      const hasDetached = detachedInput !== undefined && detachedInput !== null;
      const encodedCtxAad = aadInput instanceof ExpectedContext
        ? resolveCanonicalContextAad(aadInput)
        : null;

      return withScope((s) => {
        const detachedMsg = hasDetached
          ? s.toByteSlice(detachedInput, 'detachedPayload')
          : new Uint8Array(0);
        const aad = encodedCtxAad !== null
          ? encodedCtxAad
          : s.toOptionalByteSlice(aadInput, 'aad');
        const vkMem = s.allocNonNullBytes(senderVk);
        const envMem = s.allocBytes(envelope);
        const detMem = hasDetached ? s.allocNonNullBytes(detachedMsg) : { ptr: 0, len: 0 };
        const aadMem = s.allocBytes(aad);
        const outPair = s.allocOutPair();

        const rc = exports.ctai_wasm_verify_fault_hardened(
          suite,
          policy,
          minEpoch,
          vkMem.ptr,
          vkMem.len,
          envMem.ptr,
          envMem.len,
          detMem.ptr,
          detMem.len,
          aadMem.ptr,
          aadMem.len,
          outPair.ptrSlot,
          outPair.lenSlot,
        );
        if (rc !== Status.OK) {
          throw new CtaiError(rc);
        }
        return s.takeOutBuffer(outPair);
      });
    },

    /**
     * Opens an atomic complete-stream opener (`AtomicStreamOpener` + `BoundedMemorySink`) backed
     * by a cached `ExpandedKemKey` and canonical `CTAI-CTX-v1` AAD.
     * `maxOutputBytes = 0` defaults to `64 MiB` (values above `256 MiB` fail closed with `INVALID_ARGUMENT`).
     */
    openAtomicStreamExpanded(
      suiteOrOptions,
      recipientExpandedKeyArg,
      expectedCtxArg,
      policyArg,
      maxOutputBytesArg = 0,
    ) {
      let suite;
      let policy;
      let minEpoch;
      let reqSig = 0;
      let recipientKey;
      let expectedCtx;
      let maxOutputBytes;
      if (typeof suiteOrOptions === 'number') {
        suite = assertSuite(suiteOrOptions);
        recipientKey = recipientExpandedKeyArg;
        expectedCtx = expectedCtxArg;
        ({ policy, minEpoch } = parsePolicyParam(policyArg));
        if (
          policyArg &&
          typeof policyArg === 'object' &&
          policyArg.requireSenderSignature !== undefined
        ) {
          if (typeof policyArg.requireSenderSignature !== 'boolean') {
            throw new CtaiError(
              Status.INVALID_ARGUMENT,
              'requireSenderSignature must be a boolean',
            );
          }
          reqSig = policyArg.requireSenderSignature ? 1 : 0;
        }
        maxOutputBytes = assertU32(maxOutputBytesArg ?? 0, 'maxOutputBytes');
      } else {
        if (!suiteOrOptions || typeof suiteOrOptions !== 'object') {
          throw new CtaiError(
            Status.INVALID_ARGUMENT,
            'openAtomicStreamExpanded requires (options) or (suiteId, recipientExpandedKey, expectedCtx, policy, maxOutputBytes?)',
          );
        }
        recipientKey = suiteOrOptions.recipientKey;
        suite = resolveSuiteOption(
          suiteOrOptions,
          recipientKey instanceof ExpandedKemKey ? recipientKey.suite : Suite.DEFAULT,
        );
        policy = assertPolicy(suiteOrOptions.policy ?? Policy.SOVEREIGN_MAX);
        minEpoch = assertU32(suiteOrOptions.minEpoch ?? 1, 'minEpoch');
        if (
          suiteOrOptions.requireSenderSignature !== undefined &&
          typeof suiteOrOptions.requireSenderSignature !== 'boolean'
        ) {
          throw new CtaiError(
            Status.INVALID_ARGUMENT,
            'requireSenderSignature must be a boolean',
          );
        }
        reqSig = suiteOrOptions.requireSenderSignature ? 1 : 0;
        expectedCtx = suiteOrOptions.expectedContext;
        maxOutputBytes = assertU32(suiteOrOptions.maxOutputBytes ?? 0, 'maxOutputBytes');
      }
      if (maxOutputBytes > MAX_ATOMIC_STREAM_MAX_BYTES) {
        throw new CtaiError(
          Status.INVALID_ARGUMENT,
          `maxOutputBytes (${maxOutputBytes}) exceeds maximum ${MAX_ATOMIC_STREAM_MAX_BYTES}`,
        );
      }
      const keyHandle = requireKemKeyHandle(recipientKey, 'recipientKey');
      const ctxAad = resolveCanonicalContextAad(expectedCtx);

      const handle = withScope((s) => {
        const ctxMem = s.allocNonNullBytes(ctxAad);
        const handleSlot = s.allocRaw(4);
        const rc = exports.ctai_wasm_atomic_stream_opener_new_expanded(
          suite,
          policy,
          minEpoch,
          reqSig,
          keyHandle,
          ctxMem.ptr,
          ctxMem.len,
          maxOutputBytes,
          handleSlot,
        );
        if (rc !== Status.OK) {
          throw new CtaiError(rc);
        }
        return s.readU32(handleSlot);
      });
      return wrapHandle(
        handle,
        exports.ctai_wasm_atomic_stream_opener_free,
        (h) => new AtomicStreamOpener(h),
      );
    },
  });
}

/**
 * Creates a production-first `ctqc.prod.v1` client pinned to one of
 * `Policy.PRODUCTION_V1_SOVEREIGN`, `Policy.PRODUCTION_V1_COMPACT`, or
 * `Policy.PRODUCTION_V1_ANY` (defaulting to `Policy.PRODUCTION_V1_SOVEREIGN`).
 *
 * Rejects any non-`PRODUCTION_V1_*` policy preset immediately with `CtaiError(Status.POLICY_VIOLATION)`.
 *
 * @param {{
 *   client?: ReturnType<typeof initCtai> extends Promise<infer C> ? C : never,
 *   wasm?: Uint8Array | ArrayBuffer | ArrayBufferView | URL | string,
 *   policy?: number,
 *   minEpoch?: number,
 * }} [options]
 */
export async function createProductionV1Client(options = {}) {
  if (options === null || typeof options !== 'object') {
    throw new CtaiError(
      Status.INVALID_ARGUMENT,
      'createProductionV1Client(options) requires an options object when provided',
    );
  }
  const policy = assertPolicy(options.policy ?? Policy.PRODUCTION_V1_SOVEREIGN);
  if (!PRODUCTION_V1_POLICY_SET.has(policy)) {
    throw new CtaiError(
      Status.POLICY_VIOLATION,
      `createProductionV1Client requires Policy.PRODUCTION_V1_SOVEREIGN, Policy.PRODUCTION_V1_COMPACT, or Policy.PRODUCTION_V1_ANY (got ${policy})`,
    );
  }
  const minEpoch = assertU32(options.minEpoch ?? 1, 'minEpoch');
  let client;
  if (options.client !== undefined) {
    if (
      !options.client ||
      typeof options.client !== 'object' ||
      typeof options.client.sealAuthenticatedObjectPrepared !== 'function'
    ) {
      throw new CtaiError(
        Status.INVALID_ARGUMENT,
        'createProductionV1Client options.client must be a CtaiClient returned by initCtai()',
      );
    }
    client = options.client;
  } else {
    client = await initCtai(options.wasm);
  }

  const defaultSuite =
    policy === Policy.PRODUCTION_V1_COMPACT
      ? Suite.INTEROP_XWING
      : Suite.SOVEREIGN_MAX_FRODO;

  function requirePinnedOptions(opts, label) {
    if (!opts || typeof opts !== 'object') {
      throw new CtaiError(Status.INVALID_ARGUMENT, `${label}(options) requires an options object`);
    }
    if (opts.policy !== undefined && opts.policy !== policy) {
      throw new CtaiError(
        Status.POLICY_VIOLATION,
        `${label}: policy is pinned to ${policy} on this ProductionV1Client`,
      );
    }
    if (opts.minEpoch !== undefined && opts.minEpoch !== minEpoch) {
      throw new CtaiError(
        Status.POLICY_VIOLATION,
        `${label}: minEpoch is pinned to ${minEpoch} on this ProductionV1Client`,
      );
    }
    return opts;
  }

  function withSuiteDefault(opts, inferredSuite) {
    if (opts.suite !== undefined || opts.suiteId !== undefined) {
      return { ...opts, policy, minEpoch };
    }
    return { ...opts, suite: inferredSuite ?? defaultSuite, policy, minEpoch };
  }

  return Object.freeze({
    version: client.version,
    policy,
    minEpoch,
    defaultSuite,
    client,
    kemKeygen(opts = {}) {
      if (opts === null || typeof opts !== 'object') {
        throw new CtaiError(Status.INVALID_ARGUMENT, 'kemKeygen(options) requires an options object');
      }
      return client.kemKeygen({
        suite: opts.suite ?? defaultSuite,
        epoch: opts.epoch ?? minEpoch,
      });
    },
    sigKeygen(opts = {}) {
      if (opts === null || typeof opts !== 'object') {
        throw new CtaiError(Status.INVALID_ARGUMENT, 'sigKeygen(options) requires an options object');
      }
      return client.sigKeygen({
        suite: opts.suite ?? defaultSuite,
        epoch: opts.epoch ?? minEpoch,
      });
    },
    expandKemKey(opts) {
      if (!opts || typeof opts !== 'object') {
        throw new CtaiError(Status.INVALID_ARGUMENT, 'expandKemKey(options) requires an options object');
      }
      return client.expandKemKey({
        ...opts,
        suite: opts.suite ?? defaultSuite,
        epoch: opts.epoch ?? minEpoch,
      });
    },
    prepareSigKey(opts) {
      if (!opts || typeof opts !== 'object') {
        throw new CtaiError(Status.INVALID_ARGUMENT, 'prepareSigKey(options) requires an options object');
      }
      return client.prepareSigKey({
        ...opts,
        suite: opts.suite ?? defaultSuite,
        epoch: opts.epoch ?? minEpoch,
      });
    },
    encodeCanonicalContext(entriesOrOptions, opts) {
      return client.encodeCanonicalContext(entriesOrOptions, opts);
    },
    inspectHeader(envelope) {
      return client.inspectHeader(envelope);
    },
    sealAuthenticatedObject(opts) {
      const checked = requirePinnedOptions(opts, 'sealAuthenticatedObject');
      return client.sealAuthenticatedObjectPrepared(
        withSuiteDefault(checked, checked.senderKey?.suite),
      );
    },
    openAuthenticatedObject(opts) {
      const checked = requirePinnedOptions(opts, 'openAuthenticatedObject');
      return client.openAuthenticatedObjectExpanded(
        withSuiteDefault(checked, checked.recipientKey?.suite),
      );
    },
    openAuthenticatedObjectWithReceipt(opts) {
      const checked = requirePinnedOptions(opts, 'openAuthenticatedObjectWithReceipt');
      return client.openAuthenticatedObjectExpandedWithReceipt(
        withSuiteDefault(checked, checked.recipientKey?.suite),
      );
    },
    verifySteReceipt(opts) {
      const checked = requirePinnedOptions(opts, 'verifySteReceipt');
      return client.verifySteReceipt(withSuiteDefault(checked, defaultSuite));
    },
    seal(opts) {
      const checked = requirePinnedOptions(opts, 'seal');
      return client.seal({
        ...checked,
        suite: checked.suite ?? defaultSuite,
        policy,
        minEpoch,
      });
    },
    open(opts) {
      const checked = requirePinnedOptions(opts, 'open');
      return client.open({
        ...checked,
        suite: checked.suite ?? defaultSuite,
        policy,
        minEpoch,
      });
    },
    sign(opts) {
      const checked = requirePinnedOptions(opts, 'sign');
      return client.sign({
        ...checked,
        suite: checked.suite ?? defaultSuite,
        policy,
        minEpoch,
      });
    },
    verify(opts) {
      const checked = requirePinnedOptions(opts, 'verify');
      return client.verify({
        ...checked,
        suite: checked.suite ?? defaultSuite,
        policy,
        minEpoch,
      });
    },
    verifySignedFaultHardened(opts) {
      const checked = requirePinnedOptions(opts, 'verifySignedFaultHardened');
      return client.verifySignedFaultHardened(withSuiteDefault(checked, defaultSuite));
    },
    createStreamSealer(opts) {
      const checked = requirePinnedOptions(opts, 'createStreamSealer');
      return client.createStreamSealer({
        ...checked,
        suite: checked.suite ?? defaultSuite,
        policy,
        minEpoch,
      });
    },
    openAtomicStreamExpanded(opts) {
      const checked = requirePinnedOptions(opts, 'openAtomicStreamExpanded');
      return client.openAtomicStreamExpanded(
        withSuiteDefault(checked, checked.recipientKey?.suite),
      );
    },
  });
}
