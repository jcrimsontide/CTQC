/**
 * @file Zero-dependency WebAssembly ESM SDK for CTQC (Node.js 19+/24 & Browsers).
 */

/** Fixed private seed size in bytes for both KEM and signature seeds. */
export const SEED_BYTES = 64;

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
});

/** Recipient slot identification mode for `0x02 MultiRecip` envelopes. */
export const RecipientMode = Object.freeze({
  ROUTING_HINT: 0,
  ANONYMOUS: 1,
});

/** Wire envelope type identifiers (`0x01..0x04`). */
export const EnvelopeType = Object.freeze({
  SINGLE_RECIP: 0x01,
  MULTI_RECIP: 0x02,
  SIGNED: 0x03,
  STREAM_CHUNK: 0x04,
  SESSION_CHANNEL: 0x05,
  MERKLE_BATCH_SIGNED: 0x07,
});

/** Wire header flags (`CTAI-PQ-ENV v1`). */
export const EnvelopeFlags = Object.freeze({
  NONE: 0x0000,
  DETACHED_SIG: 0x0001,
  ATTACHED_SIG: 0x0004,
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
const MAX_WEBCRYPTO_BYTES = 65536;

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

function assertSuite(value) {
  if (!Number.isInteger(value) || value < 0 || value > 0xffff) {
    throw new CtaiError(Status.INVALID_ARGUMENT, 'suite must be a uint16 suite identifier');
  }
  return value & 0xffff;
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

  const GET_HANDLE = Symbol('ctai.handle');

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
      return new StreamSealer(handle);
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
      return new StreamOpener(handle);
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
      return new ExpandedKemKey(handle, suite, epoch);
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
      return new PreparedSigKey(handle, suite, epoch);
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
      return new StreamOpener(handle);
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
  });
}
