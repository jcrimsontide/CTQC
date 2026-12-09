#!/usr/bin/env python3
"""Cross-language wire interoperability test for CTQC v0.3 protocols.

Verifies live wire compatibility across Python (`ctqc` / `ctai-ffi`),
Node.js 24 WebAssembly (`bindings/js/src/index.mjs` / `ctai-wasm`), and
Java 22-25 FFM (`target/java-classes` / `ctai-ffi`):

1. Live `0x05 SessionChannel` (`0x0112` Full MRAE + `0x0114` AEGIS-256):
   - Python initiator <-> Node.js 24 WASM responder (persistent JSON-lines pipe)
   - Python initiator <-> Java 22-25 FFM responder (persistent JSON-lines pipe)
   - Full 1-RTT handshake (cached Matrix A on responder), bidirectional epoch-0
     frames, initiator-driven async PQ PCS rekey (`epoch 0 -> 1`), bidirectional
     epoch-1 frames, and `pq_rekey_epoch == 1` verification on both endpoints.

2. Live `0x07 MerkleBatchSigned` 3-way interop (`0x0102` Dual-PQC & `0x0201` RFC 10073):
   - Python signs 16-leaf `0x0102` batch -> Node.js 24 WASM & Java FFM verify leaf #7
     and reject tampered leaf #7.
   - Node.js 24 WASM signs 16-leaf `0x0201` batch -> Python & Java FFM verify leaf #11
     and reject tampered leaf #11.
   - Java FFM signs 16-leaf `0x0102` batch -> Python & Node.js 24 WASM verify leaf #3
     and reject tampered leaf #3.
"""

from __future__ import annotations

import base64
import json
import os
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
import { initCtai, CtaiError, Status } from '__INDEX_MJS_URI__';

const fromB64 = (s) => new Uint8Array(Buffer.from(s, 'base64'));
const toB64 = (u8) => Buffer.from(u8.buffer, u8.byteOffset, u8.byteLength).toString('base64');

const ctai = await initCtai();
let ownKey = null;
let channel = null;

function closeSession() {
  if (channel !== null) {
    channel.close();
    channel = null;
  }
  if (ownKey !== null) {
    ownKey.close();
    ownKey = null;
  }
}

const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
for await (const line of rl) {
  if (!line.trim()) continue;
  let resp;
  let shouldQuit = false;
  try {
    const req = JSON.parse(line);
    switch (req.op) {
      case 'session_accept': {
        closeSession();
        ownKey = ctai.expandKemKey({
          seed: fromB64(req.bob_seed_b64),
          suite: req.suite,
          epoch: req.epoch,
          cacheMatrixA: Boolean(req.cache_matrix_a),
        });
        const accepted = ctai.sessionAcceptExpanded({
          suite: req.suite,
          policy: req.policy,
          minEpoch: req.epoch,
          responderKey: ownKey,
          clientHello: fromB64(req.client_hello_b64),
          aad: fromB64(req.aad_b64),
        });
        channel = accepted.channel;
        const info = channel.info();
        resp = {
          ok: true,
          server_hello_b64: toB64(accepted.serverHello),
          suite_id: info.suiteId,
          pq_rekey_epoch: info.pqRekeyEpoch,
        };
        break;
      }
      case 'session_seal': {
        if (channel === null) throw new Error('no active session channel');
        const frame = channel.sealFrame(fromB64(req.plaintext_b64));
        resp = { ok: true, frame_b64: toB64(frame) };
        break;
      }
      case 'session_open': {
        if (channel === null) throw new Error('no active session channel');
        const pt = channel.openFrame(fromB64(req.frame_b64));
        resp = { ok: true, plaintext_b64: toB64(pt) };
        break;
      }
      case 'session_apply_rekey': {
        if (channel === null || ownKey === null) throw new Error('no active session channel');
        channel.applyPqRekeyExpanded({
          policy: req.policy,
          minEpoch: req.epoch,
          ownKey,
          rekeyWire: fromB64(req.rekey_wire_b64),
        });
        const info = channel.info();
        resp = {
          ok: true,
          suite_id: info.suiteId,
          pq_rekey_epoch: info.pqRekeyEpoch,
        };
        break;
      }
      case 'session_info': {
        if (channel === null) throw new Error('no active session channel');
        const info = channel.info();
        resp = {
          ok: true,
          suite_id: info.suiteId,
          pq_rekey_epoch: info.pqRekeyEpoch,
          tx_phase_generation: info.txPhaseGeneration,
          rx_phase_generation: info.rxPhaseGeneration,
        };
        break;
      }
      case 'session_close': {
        closeSession();
        resp = { ok: true };
        break;
      }
      case 'merkle_sign': {
        const kp = ctai.sigKeygen({ suite: req.suite, epoch: req.epoch });
        let prep = null;
        let batch = null;
        try {
          prep = ctai.prepareSigKey({ seed: kp.seed, suite: req.suite, epoch: req.epoch });
          const messages = req.messages_b64.map(fromB64);
          batch = ctai.merkleSignBatchPrepared({
            suite: req.suite,
            policy: req.policy,
            minEpoch: req.epoch,
            signerKey: prep,
            messages,
            aad: fromB64(req.aad_b64),
          });
          const headerWire = batch.headerWire();
          const leafCount = batch.leafCount();
          const proofWire = batch.extractProof(req.proof_index);
          resp = {
            ok: true,
            sender_vk_b64: toB64(kp.vk),
            header_wire_b64: toB64(headerWire),
            leaf_count: leafCount,
            proof_wire_b64: toB64(proofWire),
          };
        } finally {
          if (batch !== null) batch.close();
          if (prep !== null) prep.close();
          kp.zeroize();
        }
        break;
      }
      case 'merkle_verify': {
        const root = ctai.merkleVerifyHeader({
          suite: req.suite,
          policy: req.policy,
          minEpoch: req.epoch,
          senderVk: fromB64(req.sender_vk_b64),
          headerWire: fromB64(req.header_wire_b64),
          aad: fromB64(req.aad_b64),
        });
        try {
          root.verifyItemProof(fromB64(req.message_b64), fromB64(req.proof_wire_b64));
          let rejected = false;
          try {
            root.verifyItemProof(fromB64(req.tampered_message_b64), fromB64(req.proof_wire_b64));
          } catch (err) {
            if (err instanceof CtaiError && err.code === Status.AUTHENTICATION_FAILED) {
              rejected = true;
            } else {
              throw err;
            }
          }
          if (!rejected) {
            throw new Error('tampered Merkle leaf was not rejected');
          }
          resp = { ok: true, tampered_rejected: true };
        } finally {
          root.close();
        }
        break;
      }
      case 'quit': {
        closeSession();
        resp = { ok: true };
        shouldQuit = true;
        break;
      }
      default:
        throw new Error(`unknown op: ${req.op}`);
    }
  } catch (err) {
    resp = { ok: false, error: err instanceof Error ? err.message : String(err) };
  }
  process.stdout.write(JSON.stringify(resp) + '\n');
  if (shouldQuit) break;
}
closeSession();
"""


JAVA_PEER_SOURCE = r"""
import ai.crimsontide.ctai.*;
import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

public final class InteropV03Helper {
    private static final Base64.Decoder B64_DEC = Base64.getDecoder();
    private static final Base64.Encoder B64_ENC = Base64.getEncoder();

    private static ExpandedKemKey ownKey = null;
    private static SessionChannel channel = null;

    private static void closeSession() {
        if (channel != null) {
            channel.close();
            channel = null;
        }
        if (ownKey != null) {
            ownKey.close();
            ownKey = null;
        }
    }

    private static byte[] b64d(Map<String, Object> req, String key) {
        return B64_DEC.decode((String) req.get(key));
    }

    private static int reqInt(Map<String, Object> req, String key) {
        return ((Long) req.get(key)).intValue();
    }

    private static boolean reqBool(Map<String, Object> req, String key) {
        return Boolean.TRUE.equals(req.get(key));
    }

    @SuppressWarnings("unchecked")
    private static List<String> reqStringList(Map<String, Object> req, String key) {
        return (List<String>) req.get(key);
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
        try {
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
                        case "session_accept" -> {
                            closeSession();
                            Suite suite = Suite.fromId(reqInt(req, "suite"));
                            int epoch = reqInt(req, "epoch");
                            Policy policy = Policy.of(Policy.Preset.fromCode(reqInt(req, "policy")), epoch, false);
                            byte[] bobSeed = b64d(req, "bob_seed_b64");
                            ownKey = reqBool(req, "cache_matrix_a")
                                    ? ctai.expandKemKeyCachedMatrixA(suite, bobSeed, epoch)
                                    : ctai.expandKemKey(suite, bobSeed, epoch);
                            SessionAcceptResult accepted = ctai.sessionAcceptExpanded(
                                    suite,
                                    policy,
                                    ownKey,
                                    b64d(req, "client_hello_b64"),
                                    b64d(req, "aad_b64"));
                            channel = accepted.channel();
                            SessionInfo info = channel.info();
                            outJson = "{\"ok\":true,\"server_hello_b64\":\""
                                    + B64_ENC.encodeToString(accepted.serverHello())
                                    + "\",\"suite_id\":" + info.suiteId()
                                    + ",\"pq_rekey_epoch\":" + info.pqRekeyEpoch() + "}";
                        }
                        case "session_seal" -> {
                            if (channel == null) {
                                throw new IllegalStateException("no active session channel");
                            }
                            byte[] frame = channel.sealFrame(b64d(req, "plaintext_b64"));
                            outJson = "{\"ok\":true,\"frame_b64\":\"" + B64_ENC.encodeToString(frame) + "\"}";
                        }
                        case "session_open" -> {
                            if (channel == null) {
                                throw new IllegalStateException("no active session channel");
                            }
                            byte[] pt = channel.openFrame(b64d(req, "frame_b64"));
                            outJson = "{\"ok\":true,\"plaintext_b64\":\"" + B64_ENC.encodeToString(pt) + "\"}";
                        }
                        case "session_apply_rekey" -> {
                            if (channel == null || ownKey == null) {
                                throw new IllegalStateException("no active session channel");
                            }
                            int epoch = reqInt(req, "epoch");
                            Policy policy = Policy.of(Policy.Preset.fromCode(reqInt(req, "policy")), epoch, false);
                            channel.applyPqRekeyExpanded(policy, ownKey, b64d(req, "rekey_wire_b64"));
                            SessionInfo info = channel.info();
                            outJson = "{\"ok\":true,\"suite_id\":" + info.suiteId()
                                    + ",\"pq_rekey_epoch\":" + info.pqRekeyEpoch() + "}";
                        }
                        case "session_info" -> {
                            if (channel == null) {
                                throw new IllegalStateException("no active session channel");
                            }
                            SessionInfo info = channel.info();
                            outJson = "{\"ok\":true,\"suite_id\":" + info.suiteId()
                                    + ",\"pq_rekey_epoch\":" + info.pqRekeyEpoch()
                                    + ",\"tx_phase_generation\":" + info.txPhaseGeneration()
                                    + ",\"rx_phase_generation\":" + info.rxPhaseGeneration() + "}";
                        }
                        case "session_close" -> {
                            closeSession();
                            outJson = "{\"ok\":true}";
                        }
                        case "merkle_sign" -> {
                            Suite suite = Suite.fromId(reqInt(req, "suite"));
                            int epoch = reqInt(req, "epoch");
                            Policy policy = Policy.of(Policy.Preset.fromCode(reqInt(req, "policy")), epoch, false);
                            List<String> encodedMsgs = reqStringList(req, "messages_b64");
                            List<byte[]> msgs = new ArrayList<>(encodedMsgs.size());
                            for (String m : encodedMsgs) {
                                msgs.add(B64_DEC.decode(m));
                            }
                            int proofIndex = reqInt(req, "proof_index");
                            byte[] aad = b64d(req, "aad_b64");
                            try (SigKeypair kp = ctai.sigKeygen(suite, epoch);
                                 PreparedSigKey prep = ctai.prepareSigKey(suite, kp);
                                 MerkleBatch batch = ctai.merkleSignBatchPrepared(suite, policy, prep, msgs, aad)) {
                                byte[] headerWire = batch.headerWire();
                                int leafCount = batch.leafCount();
                                byte[] proofWire = batch.extractProof(proofIndex);
                                outJson = "{\"ok\":true,\"sender_vk_b64\":\""
                                        + B64_ENC.encodeToString(kp.vk())
                                        + "\",\"header_wire_b64\":\""
                                        + B64_ENC.encodeToString(headerWire)
                                        + "\",\"leaf_count\":" + leafCount
                                        + ",\"proof_wire_b64\":\""
                                        + B64_ENC.encodeToString(proofWire) + "\"}";
                            }
                        }
                        case "merkle_verify" -> {
                            Suite suite = Suite.fromId(reqInt(req, "suite"));
                            int epoch = reqInt(req, "epoch");
                            Policy policy = Policy.of(Policy.Preset.fromCode(reqInt(req, "policy")), epoch, false);
                            byte[] senderVk = b64d(req, "sender_vk_b64");
                            byte[] headerWire = b64d(req, "header_wire_b64");
                            byte[] aad = b64d(req, "aad_b64");
                            byte[] msg = b64d(req, "message_b64");
                            byte[] tamperedMsg = b64d(req, "tampered_message_b64");
                            byte[] proofWire = b64d(req, "proof_wire_b64");
                            try (VerifiedMerkleRoot root = ctai.merkleVerifyHeader(suite, policy, senderVk, headerWire, aad)) {
                                root.verifyItemProof(msg, proofWire);
                                boolean rejected = false;
                                try {
                                    root.verifyItemProof(tamperedMsg, proofWire);
                                } catch (CtaiException ex) {
                                    if (ex.statusCode() == CtaiException.ERR_AUTHENTICATION_FAILED) {
                                        rejected = true;
                                    } else {
                                        throw ex;
                                    }
                                }
                                if (!rejected) {
                                    throw new AssertionError("tampered Merkle leaf was not rejected");
                                }
                                outJson = "{\"ok\":true,\"tampered_rejected\":true}";
                            }
                        }
                        case "quit" -> {
                            closeSession();
                            outJson = "{\"ok\":true}";
                            shouldQuit = true;
                        }
                        default -> throw new IllegalArgumentException("unknown op: " + op);
                    }
                } catch (Throwable t) {
                    String err = t.getClass().getSimpleName() + ": " + (t.getMessage() == null ? "" : t.getMessage());
                    outJson = "{\"ok\":false,\"error\":\"" + jsonEscape(err) + "\"}";
                }
                System.out.println(outJson);
                System.out.flush();
                if (shouldQuit) {
                    break;
                }
            }
        } finally {
            closeSession();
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

    def call(self, payload: dict[str, Any]) -> dict[str, Any]:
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
        resp = json.loads(line)
        if not resp.get("ok"):
            raise RuntimeError(f"{self.name} peer op={payload.get('op')} failed: {resp.get('error')}")
        return resp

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


def compile_java_peer(tmpdir: Path, java_classes: Path) -> Path:
    src_path = tmpdir / "InteropV03Helper.java"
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
            f"javac failed compiling InteropV03Helper.java (rc={proc.returncode}):\n"
            f"{proc.stdout}\n{proc.stderr}"
        )
    return tmpdir


def run_session_interop(
    peer: JsonLinesPeer,
    *,
    peer_label: str,
    suite: ctqc.Suite,
    policy: ctqc.Policy,
) -> None:
    aad = f"ci:v03:session:{peer_label}:{int(suite):04x}".encode("utf-8")
    s2c_ep0_msg = f"S2C epoch-0 from {peer_label} ({int(suite):04x})".encode("utf-8")
    c2s_ep0_msg = f"C2S epoch-0 from Python to {peer_label} ({int(suite):04x})".encode("utf-8")
    c2s_ep1_msg = f"C2S epoch-1 post-PCS-rekey to {peer_label} ({int(suite):04x})".encode("utf-8")
    s2c_ep1_msg = f"S2C epoch-1 post-PCS-rekey from {peer_label} ({int(suite):04x})".encode("utf-8")

    with ctqc.kem_keygen(suite, key_epoch=1) as bob:
        pending, client_hello = ctqc.session_initiate(
            bob.ek,
            suite_id=suite,
            policy=policy,
            aad=aad,
        )
        with pending:
            accepted = peer.call(
                {
                    "op": "session_accept",
                    "suite": int(suite),
                    "policy": int(policy.preset),
                    "epoch": 1,
                    "cache_matrix_a": True,
                    "bob_seed_b64": b64e(bytes(bob.sk_seed)),
                    "client_hello_b64": b64e(client_hello),
                    "aad_b64": b64e(aad),
                }
            )
            assert accepted["suite_id"] == int(suite), accepted
            assert accepted["pq_rekey_epoch"] == 0, accepted

            s2c_ep0_wire = b64d(
                peer.call({"op": "session_seal", "plaintext_b64": b64e(s2c_ep0_msg)})["frame_b64"]
            )

            with pending.finish(b64d(accepted["server_hello_b64"])) as ch_init:
                assert ch_init.suite_id == suite
                assert ch_init.pq_rekey_epoch == 0

                opened_s2c_ep0 = ch_init.open_frame(s2c_ep0_wire)
                assert opened_s2c_ep0 == s2c_ep0_msg, (opened_s2c_ep0, s2c_ep0_msg)

                c2s_ep0_wire = ch_init.seal_frame(c2s_ep0_msg)

                pending_rekey, rekey_wire = ch_init.initiate_pq_rekey(bob.ek, policy=policy)
                with pending_rekey:
                    ch_init.activate_pq_rekey(pending_rekey)
                assert ch_init.pq_rekey_epoch == 1

                c2s_ep1_wire = ch_init.seal_frame(c2s_ep1_msg)

                opened_c2s_ep0 = b64d(
                    peer.call({"op": "session_open", "frame_b64": b64e(c2s_ep0_wire)})[
                        "plaintext_b64"
                    ]
                )
                assert opened_c2s_ep0 == c2s_ep0_msg, (opened_c2s_ep0, c2s_ep0_msg)

                rekeyed = peer.call(
                    {
                        "op": "session_apply_rekey",
                        "policy": int(policy.preset),
                        "epoch": 1,
                        "rekey_wire_b64": b64e(rekey_wire),
                    }
                )
                assert rekeyed["suite_id"] == int(suite), rekeyed
                assert rekeyed["pq_rekey_epoch"] == 1, rekeyed

                opened_c2s_ep1 = b64d(
                    peer.call({"op": "session_open", "frame_b64": b64e(c2s_ep1_wire)})[
                        "plaintext_b64"
                    ]
                )
                assert opened_c2s_ep1 == c2s_ep1_msg, (opened_c2s_ep1, c2s_ep1_msg)

                s2c_ep1_wire = b64d(
                    peer.call({"op": "session_seal", "plaintext_b64": b64e(s2c_ep1_msg)})[
                        "frame_b64"
                    ]
                )
                opened_s2c_ep1 = ch_init.open_frame(s2c_ep1_wire)
                assert opened_s2c_ep1 == s2c_ep1_msg, (opened_s2c_ep1, s2c_ep1_msg)

                peer_info = peer.call({"op": "session_info"})
                assert ch_init.pq_rekey_epoch == 1
                assert peer_info["pq_rekey_epoch"] == 1
                assert peer_info["suite_id"] == int(suite)

        peer.call({"op": "session_close"})

    print(
        f"[OK] 0x05 SessionChannel Python <-> {peer_label} "
        f"(suite=0x{int(suite):04x}, 1-RTT cached-A + bidir ep0 + PQ PCS rekey 0->1 + bidir ep1)"
    )


def verify_merkle_in_python(
    *,
    suite: ctqc.Suite,
    policy: ctqc.Policy,
    sender_vk: bytes,
    header_wire: bytes,
    aad: bytes,
    message: bytes,
    tampered_message: bytes,
    proof_wire: bytes,
) -> None:
    hdr = ctqc.inspect_header(header_wire)
    assert hdr.suite_id == suite, hdr
    assert hdr.envelope_type == ctqc.EnvelopeType.MERKLE_BATCH_SIGNED, hdr
    with ctqc.merkle_verify_header(
        sender_vk,
        header_wire,
        suite_id=suite,
        policy=policy,
        aad=aad,
    ) as root:
        root.verify_item_proof(message, proof_wire)
        try:
            root.verify_item_proof(tampered_message, proof_wire)
        except ctqc.AuthenticationFailedError:
            pass
        else:
            raise AssertionError("Python did not reject tampered Merkle leaf")


def verify_merkle_in_peer(
    peer: JsonLinesPeer,
    *,
    suite: ctqc.Suite,
    policy: ctqc.Policy,
    sender_vk: bytes,
    header_wire: bytes,
    aad: bytes,
    message: bytes,
    tampered_message: bytes,
    proof_wire: bytes,
) -> None:
    resp = peer.call(
        {
            "op": "merkle_verify",
            "suite": int(suite),
            "policy": int(policy.preset),
            "epoch": 1,
            "sender_vk_b64": b64e(sender_vk),
            "header_wire_b64": b64e(header_wire),
            "aad_b64": b64e(aad),
            "message_b64": b64e(message),
            "tampered_message_b64": b64e(tampered_message),
            "proof_wire_b64": b64e(proof_wire),
        }
    )
    assert resp.get("tampered_rejected") is True, resp


def run_merkle_3way_interop(node_peer: JsonLinesPeer, java_peer: JsonLinesPeer) -> None:
    # Case 1: Python signs 16-leaf 0x0102 Dual-PQC batch -> Node.js WASM & Java FFM verify leaf #7.
    suite_py = ctqc.Suite.SOVEREIGN_MAX_FRODO
    policy_py = ctqc.Policy.sovereign_max(min_key_epoch=1)
    aad_py = b"ci:v03:merkle:python:0102"
    leaves_py = [f"py-0102-leaf-{i:02d}".encode("utf-8") for i in range(16)]
    idx_py = 7
    tampered_py = leaves_py[idx_py] + b"!tampered"

    with ctqc.sig_keygen(suite_py, key_epoch=1) as kp, \
         ctqc.PreparedSigKey.from_keypair(kp) as prep, \
         ctqc.merkle_sign_batch_prepared(
             prep, leaves_py, suite_id=suite_py, policy=policy_py, aad=aad_py
         ) as batch:
        assert batch.leaf_count() == 16
        hdr_py = batch.header_wire()
        proof_py = batch.extract_proof(idx_py)
        vk_py = kp.vk

    verify_merkle_in_peer(
        node_peer,
        suite=suite_py,
        policy=policy_py,
        sender_vk=vk_py,
        header_wire=hdr_py,
        aad=aad_py,
        message=leaves_py[idx_py],
        tampered_message=tampered_py,
        proof_wire=proof_py,
    )
    verify_merkle_in_peer(
        java_peer,
        suite=suite_py,
        policy=policy_py,
        sender_vk=vk_py,
        header_wire=hdr_py,
        aad=aad_py,
        message=leaves_py[idx_py],
        tampered_message=tampered_py,
        proof_wire=proof_py,
    )
    print(
        "[OK] 0x07 MerkleBatchSigned Python -> Node.js 24 WASM & Java FFM "
        "(suite=0x0102, 16 leaves, leaf #7 verified + tampered rejected)"
    )

    # Case 2: Node.js 24 WASM signs 16-leaf 0x0201 RFC 10073 batch -> Python & Java FFM verify leaf #11.
    suite_js = ctqc.Suite.INTEROP_XWING
    policy_js = ctqc.Policy.interop_xwing(min_key_epoch=1)
    aad_js = b"ci:v03:merkle:nodejs:0201"
    leaves_js = [f"js-0201-leaf-{i:02d}".encode("utf-8") for i in range(16)]
    idx_js = 11
    tampered_js = leaves_js[idx_js] + b"!tampered"

    signed_js = node_peer.call(
        {
            "op": "merkle_sign",
            "suite": int(suite_js),
            "policy": int(policy_js.preset),
            "epoch": 1,
            "messages_b64": [b64e(m) for m in leaves_js],
            "aad_b64": b64e(aad_js),
            "proof_index": idx_js,
        }
    )
    assert signed_js["leaf_count"] == 16, signed_js
    vk_js = b64d(signed_js["sender_vk_b64"])
    hdr_js = b64d(signed_js["header_wire_b64"])
    proof_js = b64d(signed_js["proof_wire_b64"])

    verify_merkle_in_python(
        suite=suite_js,
        policy=policy_js,
        sender_vk=vk_js,
        header_wire=hdr_js,
        aad=aad_js,
        message=leaves_js[idx_js],
        tampered_message=tampered_js,
        proof_wire=proof_js,
    )
    verify_merkle_in_peer(
        java_peer,
        suite=suite_js,
        policy=policy_js,
        sender_vk=vk_js,
        header_wire=hdr_js,
        aad=aad_js,
        message=leaves_js[idx_js],
        tampered_message=tampered_js,
        proof_wire=proof_js,
    )
    print(
        "[OK] 0x07 MerkleBatchSigned Node.js 24 WASM -> Python & Java FFM "
        "(suite=0x0201, 16 leaves, leaf #11 verified + tampered rejected)"
    )

    # Case 3: Java FFM signs 16-leaf 0x0102 Dual-PQC batch -> Python & Node.js 24 WASM verify leaf #3.
    suite_java = ctqc.Suite.SOVEREIGN_MAX_FRODO
    policy_java = ctqc.Policy.sovereign_max(min_key_epoch=1)
    aad_java = b"ci:v03:merkle:java:0102"
    leaves_java = [f"java-0102-leaf-{i:02d}".encode("utf-8") for i in range(16)]
    idx_java = 3
    tampered_java = leaves_java[idx_java] + b"!tampered"

    signed_java = java_peer.call(
        {
            "op": "merkle_sign",
            "suite": int(suite_java),
            "policy": int(policy_java.preset),
            "epoch": 1,
            "messages_b64": [b64e(m) for m in leaves_java],
            "aad_b64": b64e(aad_java),
            "proof_index": idx_java,
        }
    )
    assert signed_java["leaf_count"] == 16, signed_java
    vk_java = b64d(signed_java["sender_vk_b64"])
    hdr_java = b64d(signed_java["header_wire_b64"])
    proof_java = b64d(signed_java["proof_wire_b64"])

    verify_merkle_in_python(
        suite=suite_java,
        policy=policy_java,
        sender_vk=vk_java,
        header_wire=hdr_java,
        aad=aad_java,
        message=leaves_java[idx_java],
        tampered_message=tampered_java,
        proof_wire=proof_java,
    )
    verify_merkle_in_peer(
        node_peer,
        suite=suite_java,
        policy=policy_java,
        sender_vk=vk_java,
        header_wire=hdr_java,
        aad=aad_java,
        message=leaves_java[idx_java],
        tampered_message=tampered_java,
        proof_wire=proof_java,
    )
    print(
        "[OK] 0x07 MerkleBatchSigned Java FFM -> Python & Node.js 24 WASM "
        "(suite=0x0102, 16 leaves, leaf #3 verified + tampered rejected)"
    )


def main() -> int:
    index_mjs = REPO_ROOT / "bindings" / "js" / "src" / "index.mjs"
    java_classes = REPO_ROOT / "target" / "java-classes"
    if not index_mjs.is_file():
        raise FileNotFoundError(f"Missing JS SDK entry point: {index_mjs}")
    if not java_classes.is_dir():
        raise FileNotFoundError(
            f"Missing compiled Java FFM classes directory: {java_classes} "
            "(compile bindings/java/src/ai/crimsontide/ctai/*.java first)"
        )

    with tempfile.TemporaryDirectory(prefix="ctqc_v03_interop_") as tmp:
        tmpdir = Path(tmp)
        node_script = tmpdir / "node_peer.mjs"
        node_script.write_text(
            NODE_PEER_TEMPLATE.replace("__INDEX_MJS_URI__", index_mjs.as_uri()),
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
            "InteropV03Helper",
        ]

        session_cases = [
            (ctqc.Suite.SOVEREIGN_TURBO_MRAE, ctqc.Policy.sovereign_max(min_key_epoch=1)),
            (ctqc.Suite.SOVEREIGN_STREAM_AEGIS, ctqc.Policy.sovereign_stream_hft(min_key_epoch=1)),
        ]

        with JsonLinesPeer("Node.js 24 WASM", node_cmd) as node_peer, \
             JsonLinesPeer("Java FFM", java_cmd) as java_peer:
            for suite, policy in session_cases:
                run_session_interop(
                    node_peer,
                    peer_label="Node.js 24 WASM",
                    suite=suite,
                    policy=policy,
                )
            for suite, policy in session_cases:
                run_session_interop(
                    java_peer,
                    peer_label="Java FFM",
                    suite=suite,
                    policy=policy,
                )
            run_merkle_3way_interop(node_peer, java_peer)

    print("ALL v0.3 3-way cross-language wire interop tests PASSED (0x05 SessionChannel + 0x07 MerkleBatchSigned)!")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
