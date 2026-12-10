#!/usr/bin/env python3
"""Cross-language positive & negative conformance matrix for CTQC Milestone M2.

Verifies wire compatibility and identical Tink-style misuse rejections across:
  - Python 3.9+ (`bindings/python`, `ctqc` / `ctai-ffi`)
  - Node.js WebAssembly (`bindings/js`, `ctai-wasm`)
  - Java 22-25 FFM (`bindings/java`, `ai.crimsontide.ctai` / `ctai-ffi`)

Covers BOTH `ctqc.prod.v1` suites:
  - `0x0102` (`CTAI-Sovereign-Max-Frodo`, `production_v1_sovereign`)
  - `0x0201` (`CTAI-Interop-XWing`, `production_v1_compact`)

Positive conformance matrix:
  a. Bit-for-bit identical `CTAI-CTX-v1` canonical AAD from differently ordered
     `STANDARD_OBJECT_V1` entry maps across Python, Node.js WASM, and Java FFM.
  b. Cross-language Authenticated Object (`0x01` mandatory `StE`) + third-party
     Malone-Lee `SteNonRepudiationReceipt` (`CTAI-RCPT-v1`) verified without the
     recipient's private key across all 3 runtime rotations on both `0x0102` and `0x0201`:
       - Python seals -> Node.js WASM opens with receipt -> Java FFM verifies receipt
       - Node.js WASM seals -> Java FFM opens with receipt -> Python verifies receipt
       - Java FFM seals -> Python opens with receipt -> Node.js WASM verifies receipt
  c. Cross-language `AtomicStreamOpener` (`0x04 StreamChunk` sealed with `CTAI-CTX-v1`
     canonical AAD -> staged and committed via `AtomicStreamOpener` across Python,
     Node.js WASM, and Java FFM) on both `0x0102` and `0x0201`.
  d. Cross-language `0x03 Signed` (attached & detached) + `verifySignedFaultHardened`
     across all three runtimes on both `0x0102` and `0x0201`.

Negative conformance matrix (ALL THREE SDKs MUST reject with identical status codes):
  a. Unsigned `0x01` envelope passed to `openAuthenticatedObjectExpanded` ->
     `POLICY_VIOLATION (-2)` in Python, Node.js WASM, and Java FFM.
  b. Wrong-tenant `ExpectedContext` swap on valid authenticated object ->
     `AUTHENTICATION_FAILED (-1)` in Python, Node.js WASM, and Java FFM.
  c. Raw non-canonical AAD (not `CTAI-CTX-v1\\0`) passed to authenticated object
     APIs (seal, open, verifySteReceipt) -> `MALFORMED_HEADER (-4)` in Python,
     Node.js WASM, and Java FFM.
  d. Tampered `SteNonRepudiationReceipt` (1-bit flip) ->
     `AUTHENTICATION_FAILED (-1)` in Python, Node.js WASM, and Java FFM.
  e. Truncated `0x04` stream (only non-final chunks pushed, `finishAndCommit()`
     called early) -> `STREAM_STATE_VIOLATION (-6)` in Python, Node.js WASM,
     and Java FFM.
  f. Surreptitious forwarding (`verifySteReceipt` presented with a different
     recipient's public `EncapsulationKey`) -> `AUTHENTICATION_FAILED (-1)` in
     Python, Node.js WASM, and Java FFM.
"""

from __future__ import annotations

import base64
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent

try:
    import ctqc
except ImportError:
    sys.path.insert(0, str(REPO_ROOT / "bindings" / "python"))
    import ctqc


def b64e(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def b64d(text: str) -> bytes:
    return base64.b64decode(text.encode("ascii"))


NODE_PEER_TEMPLATE = r"""
import readline from 'node:readline';
import {
  initCtai,
  CtaiError,
  ExpectedContext,
  CTAI_CTX_SCHEMA_STANDARD_OBJECT_V1,
} from '__INDEX_MJS_URI__';

const fromB64 = (s) => new Uint8Array(Buffer.from(s, 'base64'));
const toB64 = (u8) => Buffer.from(u8.buffer, u8.byteOffset, u8.byteLength).toString('base64');

const ctai = await initCtai('__WASM_URI__');

function buildContextOrRaw(req) {
  if (req.use_raw_aad) {
    return fromB64(req.raw_aad_b64);
  }
  const pairs = req.ctx_keys.map((k, i) => [k, fromB64(req.ctx_vals_b64[i])]);
  return ExpectedContext.standardObjectV1(pairs);
}

const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
for await (const line of rl) {
  if (!line.trim()) continue;
  let resp;
  let shouldQuit = false;
  try {
    const req = JSON.parse(line);
    switch (req.op) {
      case 'encode_context': {
        const pairs = req.ctx_keys.map((k, i) => [k, fromB64(req.ctx_vals_b64[i])]);
        const ctx = ExpectedContext.standardObjectV1(pairs);
        const aadFromCtx = ctx.toCanonicalAad(ctai);
        const aadDirect = ctai.encodeCanonicalContext(pairs, {
          schemaKind: CTAI_CTX_SCHEMA_STANDARD_OBJECT_V1,
          schemaVersion: 1,
        });
        if (Buffer.compare(Buffer.from(aadFromCtx), Buffer.from(aadDirect)) !== 0) {
          throw new Error('Node ExpectedContext.toCanonicalAad and encodeCanonicalContext diverged');
        }
        resp = { ok: true, canonical_aad_b64: toB64(aadFromCtx) };
        break;
      }
      case 'seal_auth_obj': {
        let kp = null;
        let prep = null;
        try {
          let senderSeed;
          let senderVk;
          if (req.sender_seed_b64) {
            senderSeed = fromB64(req.sender_seed_b64);
            senderVk = req.sender_vk_b64 ? fromB64(req.sender_vk_b64) : new Uint8Array(0);
          } else {
            kp = ctai.sigKeygen({ suite: req.suite, epoch: req.epoch });
            senderSeed = kp.seed;
            senderVk = kp.vk;
          }
          prep = ctai.prepareSigKey({ seed: senderSeed, suite: req.suite, epoch: req.epoch });
          const ctxInput = buildContextOrRaw(req);
          const env = ctai.sealAuthenticatedObjectPrepared(
            req.suite,
            fromB64(req.recipient_ek_b64),
            prep,
            fromB64(req.plaintext_b64),
            ctxInput,
            { policy: req.policy, minEpoch: req.epoch },
          );
          resp = {
            ok: true,
            envelope_b64: toB64(env),
            sender_vk_b64: toB64(senderVk),
          };
        } finally {
          if (prep !== null) prep.close();
          if (kp !== null) kp.zeroize();
        }
        break;
      }
      case 'open_auth_obj': {
        let dk = null;
        try {
          dk = ctai.expandKemKey({
            seed: fromB64(req.recipient_seed_b64),
            suite: req.suite,
            epoch: req.epoch,
          });
          const ctxInput = buildContextOrRaw(req);
          if (req.with_receipt) {
            const opened = ctai.openAuthenticatedObjectExpandedWithReceipt(
              req.suite,
              dk,
              fromB64(req.expected_sender_vk_b64),
              fromB64(req.envelope_b64),
              ctxInput,
              { policy: req.policy, minEpoch: req.epoch },
            );
            resp = {
              ok: true,
              plaintext_b64: toB64(opened.plaintext),
              receipt_b64: toB64(opened.receipt),
            };
          } else {
            const pt = ctai.openAuthenticatedObjectExpanded(
              req.suite,
              dk,
              fromB64(req.expected_sender_vk_b64),
              fromB64(req.envelope_b64),
              ctxInput,
              { policy: req.policy, minEpoch: req.epoch },
            );
            resp = { ok: true, plaintext_b64: toB64(pt) };
          }
        } finally {
          if (dk !== null) dk.close();
        }
        break;
      }
      case 'verify_ste_receipt': {
        const ctxInput = buildContextOrRaw(req);
        ctai.verifySteReceipt(
          req.suite,
          fromB64(req.sender_vk_b64),
          fromB64(req.expected_recipient_ek_b64),
          fromB64(req.plaintext_b64),
          ctxInput,
          fromB64(req.receipt_b64),
          { policy: req.policy, minEpoch: req.epoch },
        );
        resp = { ok: true };
        break;
      }
      case 'stream_seal': {
        const sealer = ctai.createStreamSealer({
          suite: req.suite,
          policy: req.policy,
          minEpoch: req.epoch,
          recipientEk: fromB64(req.recipient_ek_b64),
          aad: fromB64(req.aad_b64),
        });
        try {
          const chunks = req.chunks_b64.map(fromB64);
          const sealed = [];
          for (let i = 0; i < chunks.length; i += 1) {
            const isFinal = i === chunks.length - 1;
            sealed.push(toB64(sealer.sealChunk(chunks[i], isFinal)));
          }
          resp = { ok: true, sealed_chunks_b64: sealed };
        } finally {
          sealer.close();
        }
        break;
      }
      case 'atomic_stream_open': {
        let dk = null;
        let opener = null;
        try {
          dk = ctai.expandKemKey({
            seed: fromB64(req.recipient_seed_b64),
            suite: req.suite,
            epoch: req.epoch,
          });
          const ctxInput = buildContextOrRaw(req);
          opener = ctai.openAtomicStreamExpanded(
            req.suite,
            dk,
            ctxInput,
            { policy: req.policy, minEpoch: req.epoch },
            req.max_output_bytes || 0,
          );
          // Close ExpandedKemKey immediately to verify internal Arc retention.
          dk.close();
          dk = null;
          const finalFlags = [];
          for (const chunkB64 of req.chunks_b64) {
            finalFlags.push(Boolean(opener.pushChunk(fromB64(chunkB64))));
          }
          const pt = opener.finishAndCommit();
          resp = { ok: true, plaintext_b64: toB64(pt), final_flags: finalFlags };
        } finally {
          if (opener !== null) opener.close();
          if (dk !== null) dk.close();
        }
        break;
      }
      case 'sign_0x03': {
        let kp = null;
        let prep = null;
        try {
          kp = ctai.sigKeygen({ suite: req.suite, epoch: req.epoch });
          prep = ctai.prepareSigKey({ seed: kp.seed, suite: req.suite, epoch: req.epoch });
          const env = ctai.signPrepared({
            senderKey: prep,
            policy: req.policy,
            minEpoch: req.epoch,
            message: fromB64(req.message_b64),
            aad: fromB64(req.aad_b64),
            detached: Boolean(req.detached),
          });
          resp = {
            ok: true,
            sender_vk_b64: toB64(kp.vk),
            envelope_b64: toB64(env),
          };
        } finally {
          if (prep !== null) prep.close();
          if (kp !== null) kp.zeroize();
        }
        break;
      }
      case 'verify_fault_hardened': {
        const detached = req.has_detached ? fromB64(req.detached_payload_b64) : null;
        const out = ctai.verifySignedFaultHardened(
          req.suite,
          fromB64(req.sender_vk_b64),
          fromB64(req.envelope_b64),
          fromB64(req.aad_b64),
          { policy: req.policy, minEpoch: req.epoch },
          detached,
        );
        resp = { ok: true, payload_b64: toB64(out) };
        break;
      }
      case 'quit': {
        resp = { ok: true };
        shouldQuit = true;
        break;
      }
      default:
        throw new Error(`unknown op: ${req.op}`);
    }
  } catch (err) {
    resp = {
      ok: false,
      status_code: err instanceof CtaiError ? err.code : null,
      error: err instanceof Error ? err.message : String(err),
    };
  }
  process.stdout.write(JSON.stringify(resp) + '\n');
  if (shouldQuit) break;
}
"""


JAVA_PEER_SOURCE = r"""
import ai.crimsontide.ctai.*;
import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

public final class M2ConformanceHelper {
    private static final Base64.Decoder B64_DEC = Base64.getDecoder();
    private static final Base64.Encoder B64_ENC = Base64.getEncoder();

    private static byte[] b64d(Map<String, Object> req, String key) {
        return B64_DEC.decode((String) req.get(key));
    }

    private static int reqInt(Map<String, Object> req, String key) {
        return ((Long) req.get(key)).intValue();
    }

    private static long reqLong(Map<String, Object> req, String key) {
        Object val = req.get(key);
        return val == null ? 0L : (Long) val;
    }

    private static boolean reqBool(Map<String, Object> req, String key) {
        return Boolean.TRUE.equals(req.get(key));
    }

    @SuppressWarnings("unchecked")
    private static List<String> reqStringList(Map<String, Object> req, String key) {
        return (List<String>) req.get(key);
    }

    private static Map<String, byte[]> buildOrderedEntries(Map<String, Object> req) {
        List<String> keys = reqStringList(req, "ctx_keys");
        List<String> vals = reqStringList(req, "ctx_vals_b64");
        if (keys.size() != vals.size()) {
            throw new IllegalArgumentException("ctx_keys and ctx_vals_b64 length mismatch");
        }
        Map<String, byte[]> map = new LinkedHashMap<>(keys.size());
        for (int i = 0; i < keys.size(); i++) {
            map.put(keys.get(i), B64_DEC.decode(vals.get(i)));
        }
        return map;
    }

    private static String jsonEscape(String s) {
        StringBuilder sb = new StringBuilder(s.length() + 16);
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '"' -> sb.append("\\\"");
                case '\\' -> sb.append("\\\\");
                case '\n' -> sb.append("\\n");
                case '\r' -> sb.append("\\r");
                case '\t' -> sb.append("\\t");
                default -> {
                    if (c < 0x20) {
                        sb.append(String.format("\\u%04x", (int) c));
                    } else {
                        sb.append(c);
                    }
                }
            }
        }
        return sb.toString();
    }

    private static String jsonStringArray(List<String> items) {
        StringBuilder sb = new StringBuilder();
        sb.append('[');
        for (int i = 0; i < items.size(); i++) {
            if (i > 0) {
                sb.append(',');
            }
            sb.append('"').append(jsonEscape(items.get(i))).append('"');
        }
        sb.append(']');
        return sb.toString();
    }

    private static String jsonBoolArray(List<Boolean> items) {
        StringBuilder sb = new StringBuilder();
        sb.append('[');
        for (int i = 0; i < items.size(); i++) {
            if (i > 0) {
                sb.append(',');
            }
            sb.append(Boolean.TRUE.equals(items.get(i)) ? "true" : "false");
        }
        sb.append(']');
        return sb.toString();
    }

    // Minimal strict parser for flat JSON objects containing strings, ints, booleans, and string arrays.
    private static final class MiniJson {
        private final String src;
        private int pos;

        MiniJson(String src) {
            this.src = src;
        }

        private void skipWs() {
            while (pos < src.length() && Character.isWhitespace(src.charAt(pos))) {
                pos++;
            }
        }

        private char expect(char ch) {
            skipWs();
            if (pos >= src.length() || src.charAt(pos) != ch) {
                throw new IllegalArgumentException("Expected '" + ch + "' at " + pos);
            }
            pos++;
            return ch;
        }

        private String readString() {
            expect('"');
            StringBuilder sb = new StringBuilder();
            while (pos < src.length()) {
                char c = src.charAt(pos++);
                if (c == '"') {
                    return sb.toString();
                }
                if (c == '\\') {
                    char esc = src.charAt(pos++);
                    switch (esc) {
                        case '"', '\\', '/' -> sb.append(esc);
                        case 'n' -> sb.append('\n');
                        case 'r' -> sb.append('\r');
                        case 't' -> sb.append('\t');
                        case 'u' -> {
                            String hex = src.substring(pos, pos + 4);
                            pos += 4;
                            sb.append((char) Integer.parseInt(hex, 16));
                        }
                        default -> throw new IllegalArgumentException("Unsupported escape: \\" + esc);
                    }
                } else {
                    sb.append(c);
                }
            }
            throw new IllegalArgumentException("Unterminated JSON string");
        }

        private Object readValue() {
            skipWs();
            char c = src.charAt(pos);
            if (c == '"') {
                return readString();
            }
            if (c == '[') {
                pos++;
                List<String> list = new ArrayList<>();
                skipWs();
                if (src.charAt(pos) == ']') {
                    pos++;
                    return list;
                }
                while (true) {
                    list.add(readString());
                    skipWs();
                    char next = src.charAt(pos++);
                    if (next == ']') {
                        return list;
                    }
                    if (next != ',') {
                        throw new IllegalArgumentException("Expected ',' or ']' at " + pos);
                    }
                }
            }
            if (src.startsWith("true", pos)) {
                pos += 4;
                return Boolean.TRUE;
            }
            if (src.startsWith("false", pos)) {
                pos += 5;
                return Boolean.FALSE;
            }
            if (src.startsWith("null", pos)) {
                pos += 4;
                return null;
            }
            int start = pos;
            if (c == '-') {
                pos++;
            }
            while (pos < src.length() && Character.isDigit(src.charAt(pos))) {
                pos++;
            }
            return Long.valueOf(src.substring(start, pos));
        }

        Map<String, Object> parseObject() {
            Map<String, Object> map = new HashMap<>();
            expect('{');
            skipWs();
            if (src.charAt(pos) == '}') {
                pos++;
                return map;
            }
            while (true) {
                String key = readString();
                expect(':');
                Object val = readValue();
                map.put(key, val);
                skipWs();
                char next = src.charAt(pos++);
                if (next == '}') {
                    return map;
                }
                if (next != ',') {
                    throw new IllegalArgumentException("Expected ',' or '}' at " + pos);
                }
            }
        }
    }

    public static void main(String[] args) throws Exception {
        Ctqc ctai = Ctqc.load();
        BufferedReader reader = new BufferedReader(new InputStreamReader(System.in, StandardCharsets.UTF_8));
        String line;
        while ((line = reader.readLine()) != null) {
            if (line.isBlank()) {
                continue;
            }
            String outJson;
            boolean shouldQuit = false;
            try {
                Map<String, Object> req = new MiniJson(line).parseObject();
                String op = (String) req.get("op");
                switch (op) {
                    case "encode_context" -> {
                        Map<String, byte[]> ordered = buildOrderedEntries(req);
                        byte[] aadDirect = ctai.encodeCanonicalContext(
                                Ctqc.CTX_SCHEMA_STANDARD_OBJECT_V1, 1, ordered);
                        byte[] aadFromCtx = ExpectedContext.standardObjectV1(ordered).toCanonicalAad(ctai);
                        if (!Arrays.equals(aadDirect, aadFromCtx)) {
                            throw new AssertionError("Java encodeCanonicalContext and ExpectedContext.toCanonicalAad diverged");
                        }
                        outJson = "{\"ok\":true,\"canonical_aad_b64\":\""
                                + B64_ENC.encodeToString(aadFromCtx) + "\"}";
                    }
                    case "seal_auth_obj" -> {
                        Suite suite = Suite.fromId(reqInt(req, "suite"));
                        int epoch = reqInt(req, "epoch");
                        Policy policy = Policy.of(Policy.Preset.fromCode(reqInt(req, "policy")), epoch, false);
                        byte[] recipEk = b64d(req, "recipient_ek_b64");
                        byte[] pt = b64d(req, "plaintext_b64");
                        boolean useRawAad = reqBool(req, "use_raw_aad");
                        boolean hasSenderSeed = req.get("sender_seed_b64") != null;

                        if (hasSenderSeed) {
                            byte[] senderSeed = b64d(req, "sender_seed_b64");
                            byte[] senderVk = req.get("sender_vk_b64") != null
                                    ? b64d(req, "sender_vk_b64")
                                    : new byte[0];
                            try (PreparedSigKey prep = ctai.prepareSigKey(suite, senderSeed, epoch)) {
                                byte[] env = useRawAad
                                        ? ctai.sealAuthenticatedObjectPrepared(
                                                suite, policy, recipEk, prep, pt, b64d(req, "raw_aad_b64"))
                                        : ctai.sealAuthenticatedObjectPrepared(
                                                suite, policy, recipEk, prep, pt,
                                                ExpectedContext.standardObjectV1(buildOrderedEntries(req)));
                                outJson = "{\"ok\":true,\"envelope_b64\":\""
                                        + B64_ENC.encodeToString(env)
                                        + "\",\"sender_vk_b64\":\""
                                        + B64_ENC.encodeToString(senderVk) + "\"}";
                            }
                        } else {
                            try (SigKeypair kp = ctai.sigKeygen(suite, epoch);
                                 PreparedSigKey prep = ctai.prepareSigKey(suite, kp)) {
                                byte[] env = useRawAad
                                        ? ctai.sealAuthenticatedObjectPrepared(
                                                suite, policy, recipEk, prep, pt, b64d(req, "raw_aad_b64"))
                                        : ctai.sealAuthenticatedObjectPrepared(
                                                suite, policy, recipEk, prep, pt,
                                                ExpectedContext.standardObjectV1(buildOrderedEntries(req)));
                                outJson = "{\"ok\":true,\"envelope_b64\":\""
                                        + B64_ENC.encodeToString(env)
                                        + "\",\"sender_vk_b64\":\""
                                        + B64_ENC.encodeToString(kp.vk()) + "\"}";
                            }
                        }
                    }
                    case "open_auth_obj" -> {
                        Suite suite = Suite.fromId(reqInt(req, "suite"));
                        int epoch = reqInt(req, "epoch");
                        Policy policy = Policy.of(Policy.Preset.fromCode(reqInt(req, "policy")), epoch, false);
                        byte[] recipSeed = b64d(req, "recipient_seed_b64");
                        byte[] senderVk = b64d(req, "expected_sender_vk_b64");
                        byte[] env = b64d(req, "envelope_b64");
                        boolean withReceipt = reqBool(req, "with_receipt");
                        boolean useRawAad = reqBool(req, "use_raw_aad");

                        try (ExpandedKemKey dk = ctai.expandKemKey(suite, recipSeed, epoch)) {
                            if (withReceipt) {
                                OpenedAuthenticatedObject opened = useRawAad
                                        ? ctai.openAuthenticatedObjectExpandedWithReceipt(
                                                suite, policy, dk, senderVk, env, b64d(req, "raw_aad_b64"))
                                        : ctai.openAuthenticatedObjectExpandedWithReceipt(
                                                suite, policy, dk, senderVk, env,
                                                ExpectedContext.standardObjectV1(buildOrderedEntries(req)));
                                outJson = "{\"ok\":true,\"plaintext_b64\":\""
                                        + B64_ENC.encodeToString(opened.plaintext())
                                        + "\",\"receipt_b64\":\""
                                        + B64_ENC.encodeToString(opened.receipt()) + "\"}";
                            } else {
                                byte[] pt = useRawAad
                                        ? ctai.openAuthenticatedObjectExpanded(
                                                suite, policy, dk, senderVk, env, b64d(req, "raw_aad_b64"))
                                        : ctai.openAuthenticatedObjectExpanded(
                                                suite, policy, dk, senderVk, env,
                                                ExpectedContext.standardObjectV1(buildOrderedEntries(req)));
                                outJson = "{\"ok\":true,\"plaintext_b64\":\""
                                        + B64_ENC.encodeToString(pt) + "\"}";
                            }
                        }
                    }
                    case "verify_ste_receipt" -> {
                        Suite suite = Suite.fromId(reqInt(req, "suite"));
                        int epoch = reqInt(req, "epoch");
                        Policy policy = Policy.of(Policy.Preset.fromCode(reqInt(req, "policy")), epoch, false);
                        byte[] senderVk = b64d(req, "sender_vk_b64");
                        byte[] expectedRecipientEk = b64d(req, "expected_recipient_ek_b64");
                        byte[] pt = b64d(req, "plaintext_b64");
                        byte[] receipt = b64d(req, "receipt_b64");
                        if (reqBool(req, "use_raw_aad")) {
                            ctai.verifySteReceipt(
                                    suite, policy, senderVk, expectedRecipientEk, pt, b64d(req, "raw_aad_b64"), receipt);
                        } else {
                            ExpectedContext ctx = ExpectedContext.standardObjectV1(buildOrderedEntries(req));
                            ctai.verifySteReceipt(suite, policy, senderVk, expectedRecipientEk, pt, ctx, receipt);
                        }
                        outJson = "{\"ok\":true}";
                    }
                    case "stream_seal" -> {
                        Suite suite = Suite.fromId(reqInt(req, "suite"));
                        int epoch = reqInt(req, "epoch");
                        Policy policy = Policy.of(Policy.Preset.fromCode(reqInt(req, "policy")), epoch, false);
                        byte[] recipEk = b64d(req, "recipient_ek_b64");
                        byte[] aad = b64d(req, "aad_b64");
                        List<String> chunkB64s = reqStringList(req, "chunks_b64");
                        List<String> sealedOut = new ArrayList<>(chunkB64s.size());
                        try (StreamSealer sealer = ctai.createStreamSealer(suite, policy, recipEk, aad)) {
                            for (int i = 0; i < chunkB64s.size(); i++) {
                                boolean isFinal = (i == chunkB64s.size() - 1);
                                byte[] wire = sealer.sealChunk(B64_DEC.decode(chunkB64s.get(i)), isFinal);
                                sealedOut.add(B64_ENC.encodeToString(wire));
                            }
                        }
                        outJson = "{\"ok\":true,\"sealed_chunks_b64\":" + jsonStringArray(sealedOut) + "}";
                    }
                    case "atomic_stream_open" -> {
                        Suite suite = Suite.fromId(reqInt(req, "suite"));
                        int epoch = reqInt(req, "epoch");
                        Policy policy = Policy.of(Policy.Preset.fromCode(reqInt(req, "policy")), epoch, false);
                        byte[] recipSeed = b64d(req, "recipient_seed_b64");
                        List<String> chunkB64s = reqStringList(req, "chunks_b64");
                        long maxOutputBytes = reqLong(req, "max_output_bytes");
                        AtomicStreamOpener opener;
                        try (ExpandedKemKey dk = ctai.expandKemKey(suite, recipSeed, epoch)) {
                            if (reqBool(req, "use_raw_aad")) {
                                opener = AtomicStreamOpener.openExpanded(
                                        suite, policy, dk, b64d(req, "raw_aad_b64"), maxOutputBytes);
                            } else {
                                ExpectedContext ctx = ExpectedContext.standardObjectV1(buildOrderedEntries(req));
                                opener = AtomicStreamOpener.openExpanded(
                                        suite, policy, dk, ctx, maxOutputBytes);
                            }
                        }
                        // ExpandedKemKey is closed before pushing chunks to verify internal Arc retention.
                        try (AtomicStreamOpener managed = opener) {
                            List<Boolean> finalFlags = new ArrayList<>(chunkB64s.size());
                            for (String chunkB64 : chunkB64s) {
                                finalFlags.add(managed.pushChunk(B64_DEC.decode(chunkB64)));
                            }
                            byte[] pt = managed.finishAndCommit();
                            outJson = "{\"ok\":true,\"plaintext_b64\":\""
                                    + B64_ENC.encodeToString(pt)
                                    + "\",\"final_flags\":" + jsonBoolArray(finalFlags) + "}";
                        }
                    }
                    case "sign_0x03" -> {
                        Suite suite = Suite.fromId(reqInt(req, "suite"));
                        int epoch = reqInt(req, "epoch");
                        Policy policy = Policy.of(Policy.Preset.fromCode(reqInt(req, "policy")), epoch, false);
                        byte[] msg = b64d(req, "message_b64");
                        byte[] aad = b64d(req, "aad_b64");
                        boolean detached = reqBool(req, "detached");
                        try (SigKeypair kp = ctai.sigKeygen(suite, epoch);
                             PreparedSigKey prep = ctai.prepareSigKey(suite, kp)) {
                            byte[] env = ctai.signPrepared(prep, policy, msg, aad, detached);
                            outJson = "{\"ok\":true,\"sender_vk_b64\":\""
                                    + B64_ENC.encodeToString(kp.vk())
                                    + "\",\"envelope_b64\":\""
                                    + B64_ENC.encodeToString(env) + "\"}";
                        }
                    }
                    case "verify_fault_hardened" -> {
                        Suite suite = Suite.fromId(reqInt(req, "suite"));
                        int epoch = reqInt(req, "epoch");
                        Policy policy = Policy.of(Policy.Preset.fromCode(reqInt(req, "policy")), epoch, false);
                        byte[] senderVk = b64d(req, "sender_vk_b64");
                        byte[] env = b64d(req, "envelope_b64");
                        byte[] aad = b64d(req, "aad_b64");
                        byte[] detached = reqBool(req, "has_detached")
                                ? b64d(req, "detached_payload_b64")
                                : null;
                        byte[] out = ctai.verifySignedFaultHardened(suite, policy, senderVk, env, detached, aad);
                        outJson = "{\"ok\":true,\"payload_b64\":\"" + B64_ENC.encodeToString(out) + "\"}";
                    }
                    case "quit" -> {
                        outJson = "{\"ok\":true}";
                        shouldQuit = true;
                    }
                    default -> throw new IllegalArgumentException("unknown op: " + op);
                }
            } catch (CtaiException ex) {
                String err = ex.getClass().getSimpleName() + ": " + (ex.getMessage() == null ? "" : ex.getMessage());
                outJson = "{\"ok\":false,\"status_code\":" + ex.statusCode()
                        + ",\"error\":\"" + jsonEscape(err) + "\"}";
            } catch (Throwable t) {
                String err = t.getClass().getSimpleName() + ": " + (t.getMessage() == null ? "" : t.getMessage());
                outJson = "{\"ok\":false,\"status_code\":null,\"error\":\"" + jsonEscape(err) + "\"}";
            }
            System.out.println(outJson);
            System.out.flush();
            if (shouldQuit) {
                break;
            }
        }
    }
}
"""


class JsonLinesPeer:
    """Persistent subprocess peer communicating over UTF-8 JSON lines."""

    def __init__(self, name: str, cmd: list[str]) -> None:
        self.name = name
        self.cmd = cmd
        self._proc: subprocess.Popen[str] | None = None

    def __enter__(self) -> JsonLinesPeer:
        self._proc = subprocess.Popen(
            self.cmd,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            bufsize=1,
            cwd=str(REPO_ROOT),
        )
        return self

    def call_raw(self, payload: dict[str, Any]) -> dict[str, Any]:
        assert self._proc is not None
        assert self._proc.stdin is not None
        assert self._proc.stdout is not None
        self._proc.stdin.write(json.dumps(payload, separators=(",", ":")) + "\n")
        self._proc.stdin.flush()
        line = self._proc.stdout.readline()
        if not line:
            stderr = self._proc.stderr.read() if self._proc.stderr else ""
            rc = self._proc.poll()
            raise RuntimeError(
                f"{self.name} peer closed stdout unexpectedly (rc={rc}): {stderr.strip()}"
            )
        return json.loads(line)

    def call(self, payload: dict[str, Any]) -> dict[str, Any]:
        resp = self.call_raw(payload)
        if not resp.get("ok"):
            raise RuntimeError(
                f"{self.name} peer op={payload.get('op')} failed "
                f"(status={resp.get('status_code')}): {resp.get('error')}"
            )
        return resp

    def expect_rejection(
        self,
        payload: dict[str, Any],
        *,
        expected_status: int,
        label: str,
    ) -> None:
        resp = self.call_raw(payload)
        if resp.get("ok"):
            raise AssertionError(
                f"{self.name} unexpectedly ACCEPTED negative case [{label}] "
                f"(expected status {expected_status})"
            )
        actual_status = resp.get("status_code")
        if actual_status != expected_status:
            raise AssertionError(
                f"{self.name} rejected [{label}] with wrong status code: "
                f"expected {expected_status}, got {actual_status} ({resp.get('error')})"
            )

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        if self._proc is None:
            return
        try:
            if self._proc.poll() is None and self._proc.stdin is not None:
                try:
                    self.call({"op": "quit"})
                except Exception:
                    pass
                try:
                    self._proc.stdin.close()
                except Exception:
                    pass
            try:
                self._proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                self._proc.kill()
                self._proc.wait(timeout=5)
            stderr = self._proc.stderr.read() if self._proc.stderr else ""
            if exc_type is None and self._proc.returncode != 0:
                raise RuntimeError(
                    f"{self.name} peer exited with code {self._proc.returncode}: {stderr.strip()}"
                )
        finally:
            self._proc = None


def discover_ffi_library() -> Path:
    release_dir = REPO_ROOT / "target" / "release"
    if sys.platform.startswith("win"):
        preferred = ("ctai_ffi.dll", "libctai_ffi.so", "libctai_ffi.dylib")
    elif sys.platform == "darwin":
        preferred = ("libctai_ffi.dylib", "libctai_ffi.so", "ctai_ffi.dll")
    else:
        preferred = ("libctai_ffi.so", "libctai_ffi.dylib", "ctai_ffi.dll")

    for name in preferred:
        candidate = release_dir / name
        if candidate.is_file():
            return candidate
    raise FileNotFoundError(
        f"Missing release native FFI library in {release_dir} "
        "(run `cargo build --release -p ctai-ffi --locked`)"
    )


def discover_wasm_module() -> Path:
    wasm_path = REPO_ROOT / "target" / "wasm32-unknown-unknown" / "release" / "ctai_wasm.wasm"
    if not wasm_path.is_file():
        raise FileNotFoundError(
            f"Missing release WebAssembly module: {wasm_path} "
            "(run `RUSTFLAGS=\"-C target-feature=+simd128\" cargo build --release -p ctai-wasm "
            "--target wasm32-unknown-unknown --locked`)"
        )
    return wasm_path


def ensure_java_classes() -> Path:
    java_src_dir = REPO_ROOT / "bindings" / "java" / "src" / "ai" / "crimsontide" / "ctai"
    java_classes = REPO_ROOT / "target" / "java-classes"
    sources = sorted(java_src_dir.glob("*.java"))
    if not sources:
        raise FileNotFoundError(f"No Java SDK sources found in {java_src_dir}")

    needs_compile = not java_classes.is_dir()
    if not needs_compile:
        pkg_out = java_classes / "ai" / "crimsontide" / "ctai"
        for src in sources:
            cls = pkg_out / f"{src.stem}.class"
            if not cls.is_file() or cls.stat().st_mtime < src.stat().st_mtime:
                needs_compile = True
                break

    if needs_compile:
        java_classes.mkdir(parents=True, exist_ok=True)
        cmd = [
            "javac",
            "--release",
            "22",
            "-Xlint:all",
            "-Werror",
            "-d",
            str(java_classes),
            *[str(s) for s in sources],
        ]
        proc = subprocess.run(cmd, cwd=str(REPO_ROOT), capture_output=True, text=True, check=False)
        if proc.returncode != 0:
            raise RuntimeError(
                f"javac failed compiling CTQC Java SDK classes (rc={proc.returncode}):\n"
                f"{proc.stdout}\n{proc.stderr}"
            )
    return java_classes


def compile_java_peer(tmpdir: Path, java_classes: Path) -> Path:
    src_path = tmpdir / "M2ConformanceHelper.java"
    src_path.write_text(JAVA_PEER_SOURCE, encoding="utf-8")
    proc = subprocess.run(
        [
            "javac",
            "--release",
            "22",
            "-Xlint:all",
            "-Werror",
            "-cp",
            str(java_classes),
            "-d",
            str(tmpdir),
            str(src_path),
        ],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(
            f"javac failed compiling M2ConformanceHelper.java (rc={proc.returncode}):\n"
            f"{proc.stdout}\n{proc.stderr}"
        )
    return tmpdir


def ctx_fields(pairs: list[tuple[str, bytes]]) -> dict[str, Any]:
    return {
        "use_raw_aad": False,
        "ctx_keys": [k for k, _ in pairs],
        "ctx_vals_b64": [b64e(v) for _, v in pairs],
    }


def make_object_pairs(
    *,
    tenant: str,
    object_id: str,
    purpose: str = "document-encryption",
    order: str = "forward",
) -> list[tuple[str, bytes]]:
    base: list[tuple[str, bytes]] = [
        ("tenant", tenant.encode("utf-8")),
        ("application", b"ctqc-m2-conformance"),
        ("purpose", purpose.encode("utf-8")),
        ("record_type", b"settlement-record"),
        ("object_id", object_id.encode("utf-8")),
        ("policy_version", b"2026.1"),
        ("region", "kingston-jm-\u2713".encode("utf-8")),
    ]
    if order == "forward":
        return base
    if order == "reversed":
        return list(reversed(base))
    if order == "interleaved":
        return [base[3], base[0], base[6], base[2], base[5], base[1], base[4]]
    raise ValueError(f"unknown order: {order}")


def python_expect_status(fn: Any, *, expected_status: int, label: str) -> None:
    try:
        fn()
    except ctqc.CtaiError as exc:
        if int(exc.status_code) != expected_status:
            raise AssertionError(
                f"Python rejected [{label}] with wrong status code: "
                f"expected {expected_status}, got {int(exc.status_code)} ({exc})"
            ) from exc
        return
    raise AssertionError(
        f"Python unexpectedly ACCEPTED negative case [{label}] (expected status {expected_status})"
    )


# ---------------------------------------------------------------------------
# Positive Conformance Suite
# ---------------------------------------------------------------------------


def test_positive_canonical_context_parity(
    node_peer: JsonLinesPeer,
    java_peer: JsonLinesPeer,
) -> None:
    pairs_py = make_object_pairs(tenant="tenant-kingston", object_id="obj-ctx-parity", order="forward")
    pairs_node = make_object_pairs(tenant="tenant-kingston", object_id="obj-ctx-parity", order="reversed")
    pairs_java = make_object_pairs(tenant="tenant-kingston", object_id="obj-ctx-parity", order="interleaved")

    py_ctx = ctqc.ExpectedContext.standard_object_v1(dict(pairs_py))
    py_aad = py_ctx.to_canonical_aad()
    py_aad_direct = ctqc.encode_canonical_context(
        pairs_py,
        schema_kind=ctqc.CTX_SCHEMA_STANDARD_OBJECT_V1,
        schema_version=1,
    )
    assert py_aad == py_aad_direct, "Python ExpectedContext and encode_canonical_context diverged"
    assert py_aad.startswith(b"CTAI-CTX-v1\x00"), py_aad[:16]

    node_aad = b64d(
        node_peer.call({"op": "encode_context", **ctx_fields(pairs_node)})["canonical_aad_b64"]
    )
    java_aad = b64d(
        java_peer.call({"op": "encode_context", **ctx_fields(pairs_java)})["canonical_aad_b64"]
    )

    assert py_aad == node_aad, f"Python vs Node CTAI-CTX-v1 mismatch ({len(py_aad)} vs {len(node_aad)})"
    assert py_aad == java_aad, f"Python vs Java CTAI-CTX-v1 mismatch ({len(py_aad)} vs {len(java_aad)})"
    print(
        f"[OK] Positive (a): Bit-for-bit identical CTAI-CTX-v1 canonical AAD "
        f"({len(py_aad)} B, 3 distinct entry orders across Python / Node WASM / Java FFM)"
    )


def test_positive_auth_object_and_receipt_rotations(
    node_peer: JsonLinesPeer,
    java_peer: JsonLinesPeer,
    *,
    suite: ctqc.Suite,
    policy: ctqc.Policy,
) -> None:
    epoch = 2
    tag = f"0x{int(suite):04x}"

    # Rotation 1: Python seals -> Node WASM opens with receipt -> Java FFM verifies third-party receipt.
    pairs_1_seal = make_object_pairs(tenant="tenant-rot1", object_id=f"rot1-{tag}", order="forward")
    pairs_1_open = make_object_pairs(tenant="tenant-rot1", object_id=f"rot1-{tag}", order="reversed")
    pairs_1_verify = make_object_pairs(tenant="tenant-rot1", object_id=f"rot1-{tag}", order="interleaved")
    pt_1 = f"rot1-py-to-node-to-java-{tag}".encode("utf-8")

    with ctqc.kem_keygen(suite, key_epoch=epoch) as recip, \
         ctqc.sig_keygen(suite, key_epoch=epoch) as sender, \
         ctqc.prepare_sig_key(suite, sender.sk_seed, epoch=epoch) as sender_prep:
        env_1 = ctqc.seal_authenticated_object_prepared(
            suite,
            recip.ek,
            sender_prep,
            pt_1,
            ctqc.ExpectedContext.standard_object_v1(dict(pairs_1_seal)),
            policy=policy,
        )
        # Also confirm Node openAuthenticatedObjectExpanded (without receipt) succeeds.
        node_opened_plain = node_peer.call(
            {
                "op": "open_auth_obj",
                "suite": int(suite),
                "policy": int(policy.preset),
                "epoch": epoch,
                "recipient_seed_b64": b64e(bytes(recip.sk_seed)),
                "expected_sender_vk_b64": b64e(sender.vk),
                "envelope_b64": b64e(env_1),
                "with_receipt": False,
                **ctx_fields(pairs_1_open),
            }
        )
        assert b64d(node_opened_plain["plaintext_b64"]) == pt_1

        node_opened = node_peer.call(
            {
                "op": "open_auth_obj",
                "suite": int(suite),
                "policy": int(policy.preset),
                "epoch": epoch,
                "recipient_seed_b64": b64e(bytes(recip.sk_seed)),
                "expected_sender_vk_b64": b64e(sender.vk),
                "envelope_b64": b64e(env_1),
                "with_receipt": True,
                **ctx_fields(pairs_1_open),
            }
        )
        assert b64d(node_opened["plaintext_b64"]) == pt_1
        receipt_1 = b64d(node_opened["receipt_b64"])
        assert receipt_1.startswith(b"CTAI-RCPT-v1"), receipt_1[:16]

        # Java verifies third-party receipt with ZERO recipient private key!
        java_peer.call(
            {
                "op": "verify_ste_receipt",
                "suite": int(suite),
                "policy": int(policy.preset),
                "epoch": epoch,
                "sender_vk_b64": b64e(sender.vk),
                "expected_recipient_ek_b64": b64e(recip.ek),
                "plaintext_b64": b64e(pt_1),
                "receipt_b64": b64e(receipt_1),
                **ctx_fields(pairs_1_verify),
            }
        )

    # Rotation 2: Node WASM seals -> Java FFM opens with receipt -> Python verifies third-party receipt.
    pairs_2_seal = make_object_pairs(tenant="tenant-rot2", object_id=f"rot2-{tag}", order="reversed")
    pairs_2_open = make_object_pairs(tenant="tenant-rot2", object_id=f"rot2-{tag}", order="interleaved")
    pairs_2_verify = make_object_pairs(tenant="tenant-rot2", object_id=f"rot2-{tag}", order="forward")
    pt_2 = f"rot2-node-to-java-to-py-{tag}".encode("utf-8")

    with ctqc.kem_keygen(suite, key_epoch=epoch) as recip:
        recip_ek_2 = recip.ek
        node_sealed = node_peer.call(
            {
                "op": "seal_auth_obj",
                "suite": int(suite),
                "policy": int(policy.preset),
                "epoch": epoch,
                "recipient_ek_b64": b64e(recip_ek_2),
                "plaintext_b64": b64e(pt_2),
                **ctx_fields(pairs_2_seal),
            }
        )
        sender_vk_2 = b64d(node_sealed["sender_vk_b64"])
        env_2 = b64d(node_sealed["envelope_b64"])

        java_opened_plain = java_peer.call(
            {
                "op": "open_auth_obj",
                "suite": int(suite),
                "policy": int(policy.preset),
                "epoch": epoch,
                "recipient_seed_b64": b64e(bytes(recip.sk_seed)),
                "expected_sender_vk_b64": b64e(sender_vk_2),
                "envelope_b64": b64e(env_2),
                "with_receipt": False,
                **ctx_fields(pairs_2_open),
            }
        )
        assert b64d(java_opened_plain["plaintext_b64"]) == pt_2

        java_opened = java_peer.call(
            {
                "op": "open_auth_obj",
                "suite": int(suite),
                "policy": int(policy.preset),
                "epoch": epoch,
                "recipient_seed_b64": b64e(bytes(recip.sk_seed)),
                "expected_sender_vk_b64": b64e(sender_vk_2),
                "envelope_b64": b64e(env_2),
                "with_receipt": True,
                **ctx_fields(pairs_2_open),
            }
        )
        assert b64d(java_opened["plaintext_b64"]) == pt_2
        receipt_2 = b64d(java_opened["receipt_b64"])
        assert receipt_2.startswith(b"CTAI-RCPT-v1"), receipt_2[:16]

    # Python verifies third-party receipt AFTER recipient keypair is closed & zeroized!
    ctqc.verify_ste_receipt(
        suite,
        sender_vk_2,
        recip_ek_2,
        pt_2,
        ctqc.ExpectedContext.standard_object_v1(dict(pairs_2_verify)),
        receipt_2,
        policy=policy,
    )

    # Rotation 3: Java FFM seals -> Python opens with receipt -> Node WASM verifies third-party receipt.
    pairs_3_seal = make_object_pairs(tenant="tenant-rot3", object_id=f"rot3-{tag}", order="interleaved")
    pairs_3_open = make_object_pairs(tenant="tenant-rot3", object_id=f"rot3-{tag}", order="forward")
    pairs_3_verify = make_object_pairs(tenant="tenant-rot3", object_id=f"rot3-{tag}", order="reversed")
    pt_3 = f"rot3-java-to-py-to-node-{tag}".encode("utf-8")

    with ctqc.kem_keygen(suite, key_epoch=epoch) as recip, \
         ctqc.expand_kem_key(suite, recip.sk_seed, epoch=epoch) as recip_dk:
        recip_ek_3 = recip.ek
        java_sealed = java_peer.call(
            {
                "op": "seal_auth_obj",
                "suite": int(suite),
                "policy": int(policy.preset),
                "epoch": epoch,
                "recipient_ek_b64": b64e(recip_ek_3),
                "plaintext_b64": b64e(pt_3),
                **ctx_fields(pairs_3_seal),
            }
        )
        sender_vk_3 = b64d(java_sealed["sender_vk_b64"])
        env_3 = b64d(java_sealed["envelope_b64"])

        py_ctx_open = ctqc.ExpectedContext.standard_object_v1(dict(pairs_3_open))
        opened_plain_3 = ctqc.open_authenticated_object_expanded(
            suite, recip_dk, sender_vk_3, env_3, py_ctx_open, policy=policy
        )
        assert opened_plain_3 == pt_3

        opened_pt_3, receipt_3 = ctqc.open_authenticated_object_expanded_with_receipt(
            suite, recip_dk, sender_vk_3, env_3, py_ctx_open, policy=policy
        )
        assert opened_pt_3 == pt_3
        assert receipt_3.startswith(b"CTAI-RCPT-v1"), receipt_3[:16]

    # Node WASM verifies third-party receipt with ZERO recipient private key!
    node_peer.call(
        {
            "op": "verify_ste_receipt",
            "suite": int(suite),
            "policy": int(policy.preset),
            "epoch": epoch,
            "sender_vk_b64": b64e(sender_vk_3),
            "expected_recipient_ek_b64": b64e(recip_ek_3),
            "plaintext_b64": b64e(pt_3),
            "receipt_b64": b64e(receipt_3),
            **ctx_fields(pairs_3_verify),
        }
    )

    print(
        f"[OK] Positive (b): Authenticated Object + 3rd-party CTAI-RCPT-v1 receipt "
        f"(suite={tag}, Py->Node->Java, Node->Java->Py, Java->Py->Node)"
    )


def test_positive_atomic_stream_cross_lang(
    node_peer: JsonLinesPeer,
    java_peer: JsonLinesPeer,
    *,
    suite: ctqc.Suite,
    policy: ctqc.Policy,
) -> None:
    epoch = 2
    tag = f"0x{int(suite):04x}"
    pairs_py = make_object_pairs(tenant="tenant-stream", object_id=f"stream-{tag}", purpose="file-transfer", order="forward")
    pairs_node = make_object_pairs(tenant="tenant-stream", object_id=f"stream-{tag}", purpose="file-transfer", order="reversed")
    pairs_java = make_object_pairs(tenant="tenant-stream", object_id=f"stream-{tag}", purpose="file-transfer", order="interleaved")
    ctx_py = ctqc.ExpectedContext.standard_object_v1(dict(pairs_py))
    canonical_aad = ctx_py.to_canonical_aad()

    parts = [
        f"stream-chunk-0-{tag}|".encode("utf-8"),
        b"stream-chunk-1-middle|",
        b"stream-chunk-2-eof",
    ]
    expected_full = b"".join(parts)

    with ctqc.kem_keygen(suite, key_epoch=epoch) as recip, \
         ctqc.expand_kem_key(suite, recip.sk_seed, epoch=epoch) as recip_dk:
        # 1. Python seals 0x04 -> Node WASM & Java FFM open via AtomicStreamOpener
        with ctqc.StreamSealer(recip.ek, aad=canonical_aad, suite=suite, policy=policy) as sealer:
            py_chunks = [
                sealer.seal_chunk(part, is_final=(idx == len(parts) - 1))
                for idx, part in enumerate(parts)
            ]
        node_out = node_peer.call(
            {
                "op": "atomic_stream_open",
                "suite": int(suite),
                "policy": int(policy.preset),
                "epoch": epoch,
                "recipient_seed_b64": b64e(bytes(recip.sk_seed)),
                "chunks_b64": [b64e(c) for c in py_chunks],
                "max_output_bytes": 0,
                **ctx_fields(pairs_node),
            }
        )
        assert b64d(node_out["plaintext_b64"]) == expected_full
        assert node_out["final_flags"] == [False, False, True], node_out

        java_out = java_peer.call(
            {
                "op": "atomic_stream_open",
                "suite": int(suite),
                "policy": int(policy.preset),
                "epoch": epoch,
                "recipient_seed_b64": b64e(bytes(recip.sk_seed)),
                "chunks_b64": [b64e(c) for c in py_chunks],
                "max_output_bytes": 0,
                **ctx_fields(pairs_java),
            }
        )
        assert b64d(java_out["plaintext_b64"]) == expected_full
        assert java_out["final_flags"] == [False, False, True], java_out

        # 2. Node WASM seals 0x04 -> Python & Java FFM open via AtomicStreamOpener
        node_sealed = node_peer.call(
            {
                "op": "stream_seal",
                "suite": int(suite),
                "policy": int(policy.preset),
                "epoch": epoch,
                "recipient_ek_b64": b64e(recip.ek),
                "aad_b64": b64e(canonical_aad),
                "chunks_b64": [b64e(p) for p in parts],
            }
        )
        node_chunks = [b64d(c) for c in node_sealed["sealed_chunks_b64"]]
        with ctqc.AtomicStreamOpener.open_expanded(suite, recip_dk, ctx_py, policy=policy) as py_opener:
            flags = [py_opener.push_chunk(c) for c in node_chunks]
            assert flags == [False, False, True], flags
            assert py_opener.finish_and_commit() == expected_full

        java_out_2 = java_peer.call(
            {
                "op": "atomic_stream_open",
                "suite": int(suite),
                "policy": int(policy.preset),
                "epoch": epoch,
                "recipient_seed_b64": b64e(bytes(recip.sk_seed)),
                "chunks_b64": node_sealed["sealed_chunks_b64"],
                "max_output_bytes": 0,
                **ctx_fields(pairs_java),
            }
        )
        assert b64d(java_out_2["plaintext_b64"]) == expected_full

        # 3. Java FFM seals 0x04 -> Python & Node WASM open via AtomicStreamOpener
        java_sealed = java_peer.call(
            {
                "op": "stream_seal",
                "suite": int(suite),
                "policy": int(policy.preset),
                "epoch": epoch,
                "recipient_ek_b64": b64e(recip.ek),
                "aad_b64": b64e(canonical_aad),
                "chunks_b64": [b64e(p) for p in parts],
            }
        )
        java_chunks = [b64d(c) for c in java_sealed["sealed_chunks_b64"]]
        with ctqc.AtomicStreamOpener.open_expanded(suite, recip_dk, ctx_py, policy=policy) as py_opener_2:
            flags = [py_opener_2.push_chunk(c) for c in java_chunks]
            assert flags == [False, False, True], flags
            assert py_opener_2.finish_and_commit() == expected_full

        node_out_3 = node_peer.call(
            {
                "op": "atomic_stream_open",
                "suite": int(suite),
                "policy": int(policy.preset),
                "epoch": epoch,
                "recipient_seed_b64": b64e(bytes(recip.sk_seed)),
                "chunks_b64": java_sealed["sealed_chunks_b64"],
                "max_output_bytes": 0,
                **ctx_fields(pairs_node),
            }
        )
        assert b64d(node_out_3["plaintext_b64"]) == expected_full

    print(
        f"[OK] Positive (c): 0x04 AtomicStreamOpener 3-way cross-language commit "
        f"(suite={tag}, Python <-> Node WASM <-> Java FFM)"
    )


def test_positive_fault_hardened_signed_cross_lang(
    node_peer: JsonLinesPeer,
    java_peer: JsonLinesPeer,
    *,
    suite: ctqc.Suite,
    policy: ctqc.Policy,
) -> None:
    epoch = 2
    tag = f"0x{int(suite):04x}"
    aad = ctqc.ExpectedContext.standard_object_v1(
        dict(make_object_pairs(tenant="tenant-release", object_id=f"manifest-{tag}", purpose="code-signing"))
    ).to_canonical_aad()

    for detached in (False, True):
        mode = "detached" if detached else "attached"
        msg = f"fault-hardened-{mode}-{tag}".encode("utf-8")
        expected_out = b"" if detached else msg

        # 1. Python signs -> Node WASM & Java FFM verify via verifySignedFaultHardened
        with ctqc.sig_keygen(suite, key_epoch=epoch) as kp, \
             ctqc.prepare_sig_key(suite, kp.sk_seed, epoch=epoch) as prep:
            py_env = ctqc.sign_prepared(prep, msg, aad=aad, detached=detached, policy=policy)
            py_vk = kp.vk

        for peer in (node_peer, java_peer):
            resp = peer.call(
                {
                    "op": "verify_fault_hardened",
                    "suite": int(suite),
                    "policy": int(policy.preset),
                    "epoch": epoch,
                    "sender_vk_b64": b64e(py_vk),
                    "envelope_b64": b64e(py_env),
                    "aad_b64": b64e(aad),
                    "has_detached": detached,
                    "detached_payload_b64": b64e(msg) if detached else "",
                }
            )
            assert b64d(resp["payload_b64"]) == expected_out

        # 2. Node WASM signs -> Python & Java FFM verify via verifySignedFaultHardened
        node_sig = node_peer.call(
            {
                "op": "sign_0x03",
                "suite": int(suite),
                "policy": int(policy.preset),
                "epoch": epoch,
                "message_b64": b64e(msg),
                "aad_b64": b64e(aad),
                "detached": detached,
            }
        )
        node_vk = b64d(node_sig["sender_vk_b64"])
        node_env = b64d(node_sig["envelope_b64"])

        py_out = ctqc.verify_signed_fault_hardened(
            suite,
            node_vk,
            node_env,
            aad=aad,
            policy=policy,
            detached_payload=msg if detached else None,
        )
        assert py_out == expected_out

        java_resp = java_peer.call(
            {
                "op": "verify_fault_hardened",
                "suite": int(suite),
                "policy": int(policy.preset),
                "epoch": epoch,
                "sender_vk_b64": b64e(node_vk),
                "envelope_b64": b64e(node_env),
                "aad_b64": b64e(aad),
                "has_detached": detached,
                "detached_payload_b64": b64e(msg) if detached else "",
            }
        )
        assert b64d(java_resp["payload_b64"]) == expected_out

        # 3. Java FFM signs -> Python & Node WASM verify via verifySignedFaultHardened
        java_sig = java_peer.call(
            {
                "op": "sign_0x03",
                "suite": int(suite),
                "policy": int(policy.preset),
                "epoch": epoch,
                "message_b64": b64e(msg),
                "aad_b64": b64e(aad),
                "detached": detached,
            }
        )
        java_vk = b64d(java_sig["sender_vk_b64"])
        java_env = b64d(java_sig["envelope_b64"])

        py_out_2 = ctqc.verify_signed_fault_hardened(
            suite,
            java_vk,
            java_env,
            aad=aad,
            policy=policy,
            detached_payload=msg if detached else None,
        )
        assert py_out_2 == expected_out

        node_resp = node_peer.call(
            {
                "op": "verify_fault_hardened",
                "suite": int(suite),
                "policy": int(policy.preset),
                "epoch": epoch,
                "sender_vk_b64": b64e(java_vk),
                "envelope_b64": b64e(java_env),
                "aad_b64": b64e(aad),
                "has_detached": detached,
                "detached_payload_b64": b64e(msg) if detached else "",
            }
        )
        assert b64d(node_resp["payload_b64"]) == expected_out

    print(
        f"[OK] Positive (d): 0x03 Signed (attached & detached) + verifySignedFaultHardened "
        f"(suite={tag}, Python <-> Node WASM <-> Java FFM)"
    )


# ---------------------------------------------------------------------------
# Negative Conformance Matrix (Identical Rejections Across All 3 SDKs)
# ---------------------------------------------------------------------------


def test_negative_conformance_matrix(
    node_peer: JsonLinesPeer,
    java_peer: JsonLinesPeer,
    *,
    suite: ctqc.Suite,
    policy: ctqc.Policy,
) -> None:
    epoch = 2
    tag = f"0x{int(suite):04x}"
    assert policy.require_sender_signature is False

    pairs_alpha = make_object_pairs(tenant="tenant-alpha", object_id=f"neg-{tag}", order="forward")
    pairs_beta = make_object_pairs(tenant="tenant-beta", object_id=f"neg-{tag}", order="reversed")
    ctx_alpha = ctqc.ExpectedContext.standard_object_v1(dict(pairs_alpha))
    ctx_beta = ctqc.ExpectedContext.standard_object_v1(dict(pairs_beta))
    canonical_aad_alpha = ctx_alpha.to_canonical_aad()
    raw_non_canonical_aad = b"tenant=tenant-alpha|not-canonical-ctx"
    pt = f"negative-matrix-payload-{tag}".encode("utf-8")

    with ctqc.kem_keygen(suite, key_epoch=epoch) as recip, \
         ctqc.kem_keygen(suite, key_epoch=epoch) as other_recip, \
         ctqc.expand_kem_key(suite, recip.sk_seed, epoch=epoch) as recip_dk, \
         ctqc.sig_keygen(suite, key_epoch=epoch) as sender, \
         ctqc.prepare_sig_key(suite, sender.sk_seed, epoch=epoch) as sender_prep:
        # Prepare valid authenticated object, valid receipt, valid unsigned 0x01, and truncated 0x04 chunks.
        valid_auth_env = ctqc.seal_authenticated_object_prepared(
            suite, recip.ek, sender_prep, pt, ctx_alpha, policy=policy
        )
        opened_pt, valid_receipt = ctqc.open_authenticated_object_expanded_with_receipt(
            suite, recip_dk, sender.vk, valid_auth_env, ctx_alpha, policy=policy
        )
        assert opened_pt == pt

        unsigned_env = ctqc.seal(
            recip.ek,
            pt,
            aad=canonical_aad_alpha,
            suite=suite,
            policy=policy,
        )
        assert ctqc.inspect_header(unsigned_env).flags == ctqc.FLAG_NONE

        tampered_receipt = bytearray(valid_receipt)
        tampered_receipt[-1] ^= 0x01

        with ctqc.StreamSealer(recip.ek, aad=canonical_aad_alpha, suite=suite, policy=policy) as sealer:
            c0 = sealer.seal_chunk(b"trunc-chunk-0|", is_final=False)
            c1 = sealer.seal_chunk(b"trunc-chunk-1|", is_final=False)
            _c2_dropped = sealer.seal_chunk(b"trunc-chunk-2-final", is_final=True)

        recip_seed_b64 = b64e(bytes(recip.sk_seed))
        recip_ek_b64 = b64e(recip.ek)
        other_recip_ek_b64 = b64e(other_recip.ek)
        sender_seed_b64 = b64e(bytes(sender.sk_seed))
        sender_vk_b64 = b64e(sender.vk)

        # Negative (a): Unsigned 0x01 envelope -> openAuthenticatedObjectExpanded REJECTED (POLICY_VIOLATION = -2)
        neg_a_status = int(ctqc.StatusCode.POLICY_VIOLATION)
        python_expect_status(
            lambda: ctqc.open_authenticated_object_expanded(
                suite, recip_dk, sender.vk, unsigned_env, ctx_alpha, policy=policy
            ),
            expected_status=neg_a_status,
            label=f"{tag}/neg-a-unsigned-downgrade",
        )
        python_expect_status(
            lambda: ctqc.open_authenticated_object_expanded_with_receipt(
                suite, recip_dk, sender.vk, unsigned_env, ctx_alpha, policy=policy
            ),
            expected_status=neg_a_status,
            label=f"{tag}/neg-a-unsigned-downgrade-with-receipt",
        )
        for peer in (node_peer, java_peer):
            for with_receipt in (False, True):
                peer.expect_rejection(
                    {
                        "op": "open_auth_obj",
                        "suite": int(suite),
                        "policy": int(policy.preset),
                        "epoch": epoch,
                        "recipient_seed_b64": recip_seed_b64,
                        "expected_sender_vk_b64": sender_vk_b64,
                        "envelope_b64": b64e(unsigned_env),
                        "with_receipt": with_receipt,
                        **ctx_fields(pairs_alpha),
                    },
                    expected_status=neg_a_status,
                    label=f"{tag}/neg-a-unsigned-downgrade(receipt={with_receipt})",
                )
        print(f"[OK] Negative (a): Unsigned 0x01 downgrade -> POLICY_VIOLATION ({neg_a_status}) across Python / Node WASM / Java FFM (suite={tag})")

        # Negative (b): Wrong-tenant ExpectedContext swap -> REJECTED (AUTHENTICATION_FAILED = -1)
        neg_b_status = int(ctqc.StatusCode.AUTHENTICATION_FAILED)
        python_expect_status(
            lambda: ctqc.open_authenticated_object_expanded(
                suite, recip_dk, sender.vk, valid_auth_env, ctx_beta, policy=policy
            ),
            expected_status=neg_b_status,
            label=f"{tag}/neg-b-wrong-tenant",
        )
        for peer in (node_peer, java_peer):
            peer.expect_rejection(
                {
                    "op": "open_auth_obj",
                    "suite": int(suite),
                    "policy": int(policy.preset),
                    "epoch": epoch,
                    "recipient_seed_b64": recip_seed_b64,
                    "expected_sender_vk_b64": sender_vk_b64,
                    "envelope_b64": b64e(valid_auth_env),
                    "with_receipt": False,
                    **ctx_fields(pairs_beta),
                },
                expected_status=neg_b_status,
                label=f"{tag}/neg-b-wrong-tenant",
            )
        print(f"[OK] Negative (b): Wrong-tenant ExpectedContext swap -> AUTHENTICATION_FAILED ({neg_b_status}) across Python / Node WASM / Java FFM (suite={tag})")

        # Negative (c): Raw non-canonical AAD (not CTAI-CTX-v1\0) -> REJECTED (MALFORMED_HEADER = -4)
        neg_c_status = int(ctqc.StatusCode.MALFORMED_HEADER)
        python_expect_status(
            lambda: ctqc.seal_authenticated_object_prepared(
                suite, recip.ek, sender_prep, pt, raw_non_canonical_aad, policy=policy
            ),
            expected_status=neg_c_status,
            label=f"{tag}/neg-c-raw-aad-seal",
        )
        python_expect_status(
            lambda: ctqc.open_authenticated_object_expanded(
                suite, recip_dk, sender.vk, valid_auth_env, raw_non_canonical_aad, policy=policy
            ),
            expected_status=neg_c_status,
            label=f"{tag}/neg-c-raw-aad-open",
        )
        python_expect_status(
            lambda: ctqc.verify_ste_receipt(
                suite, sender.vk, recip.ek, pt, raw_non_canonical_aad, valid_receipt, policy=policy
            ),
            expected_status=neg_c_status,
            label=f"{tag}/neg-c-raw-aad-receipt",
        )
        for peer in (node_peer, java_peer):
            peer.expect_rejection(
                {
                    "op": "seal_auth_obj",
                    "suite": int(suite),
                    "policy": int(policy.preset),
                    "epoch": epoch,
                    "recipient_ek_b64": recip_ek_b64,
                    "sender_seed_b64": sender_seed_b64,
                    "sender_vk_b64": sender_vk_b64,
                    "plaintext_b64": b64e(pt),
                    "use_raw_aad": True,
                    "raw_aad_b64": b64e(raw_non_canonical_aad),
                },
                expected_status=neg_c_status,
                label=f"{tag}/neg-c-raw-aad-seal",
            )
            peer.expect_rejection(
                {
                    "op": "open_auth_obj",
                    "suite": int(suite),
                    "policy": int(policy.preset),
                    "epoch": epoch,
                    "recipient_seed_b64": recip_seed_b64,
                    "expected_sender_vk_b64": sender_vk_b64,
                    "envelope_b64": b64e(valid_auth_env),
                    "with_receipt": False,
                    "use_raw_aad": True,
                    "raw_aad_b64": b64e(raw_non_canonical_aad),
                },
                expected_status=neg_c_status,
                label=f"{tag}/neg-c-raw-aad-open",
            )
            peer.expect_rejection(
                {
                    "op": "verify_ste_receipt",
                    "suite": int(suite),
                    "policy": int(policy.preset),
                    "epoch": epoch,
                    "sender_vk_b64": sender_vk_b64,
                    "expected_recipient_ek_b64": recip_ek_b64,
                    "plaintext_b64": b64e(pt),
                    "receipt_b64": b64e(valid_receipt),
                    "use_raw_aad": True,
                    "raw_aad_b64": b64e(raw_non_canonical_aad),
                },
                expected_status=neg_c_status,
                label=f"{tag}/neg-c-raw-aad-receipt",
            )
        print(f"[OK] Negative (c): Raw non-canonical AAD -> MALFORMED_HEADER ({neg_c_status}) across Python / Node WASM / Java FFM (suite={tag})")

        # Negative (d): Tampered SteNonRepudiationReceipt (1-bit flip) -> REJECTED (AUTHENTICATION_FAILED = -1)
        neg_d_status = int(ctqc.StatusCode.AUTHENTICATION_FAILED)
        python_expect_status(
            lambda: ctqc.verify_ste_receipt(
                suite, sender.vk, recip.ek, pt, ctx_alpha, bytes(tampered_receipt), policy=policy
            ),
            expected_status=neg_d_status,
            label=f"{tag}/neg-d-tampered-receipt",
        )
        for peer in (node_peer, java_peer):
            peer.expect_rejection(
                {
                    "op": "verify_ste_receipt",
                    "suite": int(suite),
                    "policy": int(policy.preset),
                    "epoch": epoch,
                    "sender_vk_b64": sender_vk_b64,
                    "expected_recipient_ek_b64": recip_ek_b64,
                    "plaintext_b64": b64e(pt),
                    "receipt_b64": b64e(bytes(tampered_receipt)),
                    **ctx_fields(pairs_alpha),
                },
                expected_status=neg_d_status,
                label=f"{tag}/neg-d-tampered-receipt",
            )
        print(f"[OK] Negative (d): Tampered CTAI-RCPT-v1 receipt (1-bit flip) -> AUTHENTICATION_FAILED ({neg_d_status}) across Python / Node WASM / Java FFM (suite={tag})")

        # Negative (e): Truncated 0x04 stream (finishAndCommit before isFinal) -> REJECTED (STREAM_STATE_VIOLATION = -6)
        neg_e_status = int(ctqc.StatusCode.STREAM_STATE_VIOLATION)

        def _py_truncated_stream() -> None:
            with ctqc.AtomicStreamOpener.open_expanded(suite, recip_dk, ctx_alpha, policy=policy) as op:
                assert op.push_chunk(c0) is False
                assert op.push_chunk(c1) is False
                op.finish_and_commit()

        python_expect_status(
            _py_truncated_stream,
            expected_status=neg_e_status,
            label=f"{tag}/neg-e-truncated-stream",
        )
        for peer in (node_peer, java_peer):
            peer.expect_rejection(
                {
                    "op": "atomic_stream_open",
                    "suite": int(suite),
                    "policy": int(policy.preset),
                    "epoch": epoch,
                    "recipient_seed_b64": recip_seed_b64,
                    "chunks_b64": [b64e(c0), b64e(c1)],
                    "max_output_bytes": 0,
                    **ctx_fields(pairs_alpha),
                },
                expected_status=neg_e_status,
                label=f"{tag}/neg-e-truncated-stream",
            )
        print(f"[OK] Negative (e): Truncated 0x04 stream -> STREAM_STATE_VIOLATION ({neg_e_status}) across Python / Node WASM / Java FFM (suite={tag})")

        # Negative (f): Surreptitious forwarding (wrong expected_recipient_ek) -> REJECTED (AUTHENTICATION_FAILED = -1)
        neg_f_status = int(ctqc.StatusCode.AUTHENTICATION_FAILED)
        python_expect_status(
            lambda: ctqc.verify_ste_receipt(
                suite, sender.vk, other_recip.ek, pt, ctx_alpha, valid_receipt, policy=policy
            ),
            expected_status=neg_f_status,
            label=f"{tag}/neg-f-surreptitious-forwarding",
        )
        for peer in (node_peer, java_peer):
            peer.expect_rejection(
                {
                    "op": "verify_ste_receipt",
                    "suite": int(suite),
                    "policy": int(policy.preset),
                    "epoch": epoch,
                    "sender_vk_b64": sender_vk_b64,
                    "expected_recipient_ek_b64": other_recip_ek_b64,
                    "plaintext_b64": b64e(pt),
                    "receipt_b64": b64e(valid_receipt),
                    **ctx_fields(pairs_alpha),
                },
                expected_status=neg_f_status,
                label=f"{tag}/neg-f-surreptitious-forwarding",
            )
        print(f"[OK] Negative (f): Surreptitious forwarding (wrong recipient EK) -> AUTHENTICATION_FAILED ({neg_f_status}) across Python / Node WASM / Java FFM (suite={tag})")


def main() -> int:
    for tool in ("node", "java", "javac"):
        if shutil.which(tool) is None:
            raise FileNotFoundError(f"Required runtime tool not found on PATH: {tool}")

    ffi_lib = discover_ffi_library()
    wasm_path = discover_wasm_module()
    index_mjs = REPO_ROOT / "bindings" / "js" / "src" / "index.mjs"
    if not index_mjs.is_file():
        raise FileNotFoundError(f"Missing JS SDK entry point: {index_mjs}")
    java_classes = ensure_java_classes()

    print(
        f"CTQC M2 Cross-Language Conformance Matrix\n"
        f"  FFI library : {ffi_lib}\n"
        f"  WASM module : {wasm_path}\n"
        f"  Java classes: {java_classes}"
    )

    with tempfile.TemporaryDirectory(prefix="ctqc_m2_conformance_") as tmp:
        tmpdir = Path(tmp)
        node_script = tmpdir / "node_m2_peer.mjs"
        node_script.write_text(
            NODE_PEER_TEMPLATE
            .replace("__INDEX_MJS_URI__", index_mjs.as_uri())
            .replace("__WASM_URI__", wasm_path.as_uri()),
            encoding="utf-8",
        )
        java_out = compile_java_peer(tmpdir, java_classes)
        java_cp = f"{java_classes}{os.pathsep}{java_out}"

        node_cmd = ["node", str(node_script)]
        java_cmd = [
            "java",
            "--enable-native-access=ALL-UNNAMED",
            "-cp",
            java_cp,
            "M2ConformanceHelper",
        ]

        suite_matrix = [
            (ctqc.Suite.SOVEREIGN_MAX_FRODO, ctqc.Policy.production_v1_sovereign(min_key_epoch=2)),
            (ctqc.Suite.INTEROP_XWING, ctqc.Policy.production_v1_compact(min_key_epoch=2)),
        ]

        with JsonLinesPeer("Node.js WASM", node_cmd) as node_peer, \
             JsonLinesPeer("Java FFM", java_cmd) as java_peer:
            test_positive_canonical_context_parity(node_peer, java_peer)

            for suite, policy in suite_matrix:
                test_positive_auth_object_and_receipt_rotations(
                    node_peer, java_peer, suite=suite, policy=policy
                )
                test_positive_atomic_stream_cross_lang(
                    node_peer, java_peer, suite=suite, policy=policy
                )
                test_positive_fault_hardened_signed_cross_lang(
                    node_peer, java_peer, suite=suite, policy=policy
                )

            for suite, policy in suite_matrix:
                test_negative_conformance_matrix(
                    node_peer, java_peer, suite=suite, policy=policy
                )

    print(
        "ALL M2 5-language positive & negative conformance matrix checks PASSED "
        "(0x0102 production_v1_sovereign & 0x0201 production_v1_compact across "
        "Python <-> Node.js WASM <-> Java 22-25 FFM)!"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
