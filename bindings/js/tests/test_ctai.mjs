import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { describe, it } from 'node:test';
import {
  CTAI_CTX_SCHEMA_CUSTOM,
  CTAI_CTX_SCHEMA_STANDARD_OBJECT_V1,
  CTAI_CTX_SCHEMA_STANDARD_RPC_V1,
  CTAI_DEFAULT_ATOMIC_STREAM_MAX_BYTES,
  CtaiError,
  EnvelopeFlags,
  EnvelopeType,
  ExpectedContext,
  PRODUCTION_V1_PRESETS,
  Policy,
  RecipientMode,
  SEED_BYTES,
  STANDARD_OBJECT_V1_KEYS,
  STANDARD_RPC_V1_KEYS,
  Status,
  Suite,
  createProductionV1Client,
  initCtai,
  statusMessage,
  zeroize,
} from '../src/index.mjs';

const encoder = new TextEncoder();
const decoder = new TextDecoder();

function assertCtaiStatus(fn, expectedCode, label) {
  assert.throws(
    fn,
    (err) => {
      assert.ok(err instanceof CtaiError, `${label}: expected CtaiError, got ${err}`);
      assert.equal(
        err.code,
        expectedCode,
        `${label}: expected status ${expectedCode}, got ${err.code} (${err.message})`,
      );
      return true;
    },
    label,
  );
}

describe('CTQC WebAssembly SDK', async () => {
  const ctai = await initCtai();

  it('supports direct Uint8Array WASM instantiation (browser/bundler path)', async () => {
    const wasmUrl = new URL('../../../target/wasm32-unknown-unknown/release/ctai_wasm.wasm', import.meta.url);
    const bytes = await readFile(wasmUrl);
    const direct = await initCtai(bytes);
    assert.ok(direct.version.length > 0);
    assert.equal(direct.version, ctai.version);
    assert.match(statusMessage(Status.AUTHENTICATION_FAILED), /authentication/i);
  });

  it('roundtrips 0x01 SingleRecip StE across 0x0102, 0x0101, 0x0103, 0x0201, and 0x0301', () => {
    const matrix = [
      { suite: Suite.SOVEREIGN_MAX_FRODO, policy: Policy.SOVEREIGN_MAX, name: '0x0102' },
      { suite: Suite.SOVEREIGN_MAX_HQC, policy: Policy.SOVEREIGN_MAX_NON_LATTICE, name: '0x0101' },
      { suite: Suite.SOVEREIGN_BALANCED, policy: Policy.SOVEREIGN_BALANCED_NON_MRAE, name: '0x0103' },
      { suite: Suite.INTEROP_XWING, policy: Policy.INTEROP_XWING, name: '0x0201' },
      { suite: Suite.CNSA2_STRICT, policy: Policy.CNSA2_STRICT_OPT_IN, name: '0x0301' },
    ];

    for (const { suite, policy, name } of matrix) {
      const bob = ctai.kemKeygen({ suite, epoch: 3 });
      const alice = ctai.sigKeygen({ suite, epoch: 3 });
      const eve = ctai.sigKeygen({ suite, epoch: 3 });
      assert.equal(bob.seed.byteLength, SEED_BYTES);
      assert.equal(alice.seed.byteLength, SEED_BYTES);

      const pt = encoder.encode(`suite-${name}-confidential-payload`);
      const aad = encoder.encode(`aad-${name}`);

      const env = ctai.seal({
        suite,
        policy,
        minEpoch: 3,
        requireSenderSignature: true,
        recipientEk: bob.ek,
        senderSeed: alice.seed,
        senderEpoch: 3,
        plaintext: pt,
        aad,
      });

      const hdr = ctai.inspectHeader(env);
      assert.equal(hdr.suite, suite);
      assert.equal(hdr.envelopeType, EnvelopeType.SINGLE_RECIP);
      assert.equal(hdr.flags, EnvelopeFlags.ATTACHED_SIG);
      assert.equal(hdr.keyEpoch, 3);

      const opened = ctai.open({
        suite,
        policy,
        minEpoch: 3,
        requireSenderSignature: true,
        recipientSeed: bob.seed,
        recipientEpoch: 3,
        expectedSenderVk: alice.vk,
        envelope: env,
        aad,
      });
      assert.deepEqual(opened, pt);

      // Tampered AAD must fail with AUTHENTICATION_FAILED (-1)
      assertCtaiStatus(
        () =>
          ctai.open({
            suite,
            policy,
            minEpoch: 3,
            requireSenderSignature: true,
            recipientSeed: bob.seed,
            recipientEpoch: 3,
            expectedSenderVk: alice.vk,
            envelope: env,
            aad: 'tampered-aad',
          }),
        Status.AUTHENTICATION_FAILED,
        `${name} tampered AAD`,
      );

      // Wrong expectedSenderVk must fail with AUTHENTICATION_FAILED (-1)
      assertCtaiStatus(
        () =>
          ctai.open({
            suite,
            policy,
            minEpoch: 3,
            requireSenderSignature: true,
            recipientSeed: bob.seed,
            recipientEpoch: 3,
            expectedSenderVk: eve.vk,
            envelope: env,
            aad,
          }),
        Status.AUTHENTICATION_FAILED,
        `${name} wrong sender VK`,
      );

      // Unsigned downgrade rejected when caller expects sender signature
      const unsignedEnv = ctai.seal({
        suite,
        policy,
        minEpoch: 3,
        requireSenderSignature: false,
        recipientEk: bob.ek,
        plaintext: pt,
        aad,
      });
      const unsignedHdr = ctai.inspectHeader(unsignedEnv);
      assert.equal(unsignedHdr.flags, EnvelopeFlags.NONE);

      assertCtaiStatus(
        () =>
          ctai.open({
            suite,
            policy,
            minEpoch: 3,
            requireSenderSignature: true,
            recipientSeed: bob.seed,
            recipientEpoch: 3,
            expectedSenderVk: alice.vk,
            envelope: unsignedEnv,
            aad,
          }),
        Status.POLICY_VIOLATION,
        `${name} unsigned downgrade with requireSenderSignature`,
      );

      assertCtaiStatus(
        () =>
          ctai.open({
            suite,
            policy,
            minEpoch: 3,
            requireSenderSignature: false,
            recipientSeed: bob.seed,
            recipientEpoch: 3,
            expectedSenderVk: alice.vk,
            envelope: unsignedEnv,
            aad,
          }),
        Status.POLICY_VIOLATION,
        `${name} unsigned downgrade with expectedSenderVk`,
      );
    }
  });

  it('enforces symmetric policy anti-downgrade and key epoch expiration', () => {
    // Default SovereignMax rejects 0x0201, 0x0301, 0x0103
    for (const suite of [Suite.INTEROP_XWING, Suite.CNSA2_STRICT, Suite.SOVEREIGN_BALANCED]) {
      const bob = ctai.kemKeygen({ suite, epoch: 1 });
      assertCtaiStatus(
        () =>
          ctai.seal({
            suite,
            policy: Policy.SOVEREIGN_MAX,
            minEpoch: 1,
            recipientEk: bob.ek,
            plaintext: 'blocked',
          }),
        Status.POLICY_VIOLATION,
        `SOVEREIGN_MAX blocks suite 0x${suite.toString(16)}`,
      );
    }

    // Non-lattice SovereignMax rejects interim 0x0102 Frodo
    const frodoBob = ctai.kemKeygen({ suite: Suite.SOVEREIGN_MAX_FRODO, epoch: 1 });
    assertCtaiStatus(
      () =>
        ctai.seal({
          suite: Suite.SOVEREIGN_MAX_FRODO,
          policy: Policy.SOVEREIGN_MAX_NON_LATTICE,
          minEpoch: 1,
          recipientEk: frodoBob.ek,
          plaintext: 'blocked',
        }),
      Status.POLICY_VIOLATION,
      'SOVEREIGN_MAX_NON_LATTICE blocks 0x0102',
    );

    // Expired epoch rejected on seal & open
    const retired = ctai.kemKeygen({ suite: Suite.INTEROP_XWING, epoch: 4 });
    assertCtaiStatus(
      () =>
        ctai.seal({
          suite: Suite.INTEROP_XWING,
          policy: Policy.INTEROP_XWING,
          minEpoch: 5,
          recipientEk: retired.ek,
          plaintext: 'old-epoch',
        }),
      Status.KEY_EPOCH_EXPIRED,
      'Retired key rejected on seal',
    );

    const envEpoch4 = ctai.seal({
      suite: Suite.INTEROP_XWING,
      policy: Policy.INTEROP_XWING,
      minEpoch: 4,
      recipientEk: retired.ek,
      plaintext: 'epoch-4',
    });
    assertCtaiStatus(
      () =>
        ctai.open({
          suite: Suite.INTEROP_XWING,
          policy: Policy.INTEROP_XWING,
          minEpoch: 5,
          recipientSeed: retired.seed,
          recipientEpoch: 4,
          envelope: envEpoch4,
        }),
      Status.KEY_EPOCH_EXPIRED,
      'Retired envelope rejected on open',
    );
  });

  it('supports 0x02 MultiRecip in Anonymous and RoutingHint modes and rejects outsiders', () => {
    const suite = Suite.SOVEREIGN_MAX_FRODO;
    const policy = Policy.SOVEREIGN_MAX;

    const alice = ctai.kemKeygen({ suite, epoch: 2 });
    const bob = ctai.kemKeygen({ suite, epoch: 2 });
    const charlie = ctai.kemKeygen({ suite, epoch: 2 });
    const eve = ctai.kemKeygen({ suite, epoch: 2 });
    const sender = ctai.sigKeygen({ suite, epoch: 2 });

    const payload = encoder.encode('multi-recipient-secret-directive');
    const aad = 'multi:aad:v1';

    for (const mode of [RecipientMode.ANONYMOUS, RecipientMode.ROUTING_HINT]) {
      const env = ctai.multiSeal({
        suite,
        policy,
        minEpoch: 2,
        requireSenderSignature: true,
        recipientEks: [alice.ek, bob.ek, charlie.ek],
        mode,
        senderSeed: sender.seed,
        senderEpoch: 2,
        plaintext: payload,
        aad,
      });

      const hdr = ctai.inspectHeader(env);
      assert.equal(hdr.suite, suite);
      assert.equal(hdr.envelopeType, EnvelopeType.MULTI_RECIP);
      assert.equal(hdr.flags, EnvelopeFlags.ATTACHED_SIG);
      assert.equal(hdr.keyEpoch, 2);

      for (const recip of [alice, bob, charlie]) {
        const opened = ctai.multiOpen({
          suite,
          policy,
          minEpoch: 2,
          requireSenderSignature: true,
          recipientSeed: recip.seed,
          recipientEpoch: 2,
          expectedSenderVk: sender.vk,
          envelope: env,
          aad,
        });
        assert.deepEqual(opened, payload);
      }

      // Outsider Eve must fail uniformly with AUTHENTICATION_FAILED (-1)
      assertCtaiStatus(
        () =>
          ctai.multiOpen({
            suite,
            policy,
            minEpoch: 2,
            requireSenderSignature: true,
            recipientSeed: eve.seed,
            recipientEpoch: 2,
            expectedSenderVk: sender.vk,
            envelope: env,
            aad,
          }),
        Status.AUTHENTICATION_FAILED,
        `MultiRecip mode=${mode} rejects outsider`,
      );
    }

    // 0x0301 CNSA-2.0-Strict strictly forbids MultiRecip even under CNSA2_STRICT_OPT_IN
    const cnsaBob = ctai.kemKeygen({ suite: Suite.CNSA2_STRICT, epoch: 1 });
    assertCtaiStatus(
      () =>
        ctai.multiSeal({
          suite: Suite.CNSA2_STRICT,
          policy: Policy.CNSA2_STRICT_OPT_IN,
          minEpoch: 1,
          recipientEks: [cnsaBob.ek],
          mode: RecipientMode.ROUTING_HINT,
          plaintext: 'forbidden',
        }),
      Status.POLICY_VIOLATION,
      'CNSA2_STRICT forbids MultiRecip',
    );
  });

  it('supports 0x03 Signed attached & detached signatures and rejects tampering', () => {
    const suite = Suite.INTEROP_XWING;
    const policy = Policy.INTEROP_XWING;
    const signer = ctai.sigKeygen({ suite, epoch: 5 });
    const message = encoder.encode('signed-software-manifest-v2');
    const aad = 'channel:manifest';

    // Attached signature
    const attached = ctai.sign({
      suite,
      policy,
      minEpoch: 5,
      senderSeed: signer.seed,
      senderEpoch: 5,
      message,
      aad,
      detached: false,
    });
    const attHdr = ctai.inspectHeader(attached);
    assert.equal(attHdr.envelopeType, EnvelopeType.SIGNED);
    assert.equal(attHdr.flags, EnvelopeFlags.NONE);
    assert.equal(attHdr.keyEpoch, 5);

    const recovered = ctai.verify({
      suite,
      policy,
      minEpoch: 5,
      senderVk: signer.vk,
      envelope: attached,
      aad,
    });
    assert.deepEqual(recovered, message);

    assertCtaiStatus(
      () =>
        ctai.verify({
          suite,
          policy,
          minEpoch: 5,
          senderVk: signer.vk,
          envelope: attached,
          aad: 'wrong-aad',
        }),
      Status.AUTHENTICATION_FAILED,
      'Attached signature tampered AAD',
    );

    assertCtaiStatus(
      () =>
        ctai.verify({
          suite,
          policy,
          minEpoch: 5,
          senderVk: signer.vk,
          envelope: attached,
          detachedMessage: message,
          aad,
        }),
      Status.MALFORMED_HEADER,
      'Attached envelope rejects extra detachedMessage',
    );

    // Detached signature
    const detached = ctai.sign({
      suite,
      policy,
      minEpoch: 5,
      senderSeed: signer.seed,
      senderEpoch: 5,
      message,
      aad,
      detached: true,
    });
    const detHdr = ctai.inspectHeader(detached);
    assert.equal(detHdr.envelopeType, EnvelopeType.SIGNED);
    assert.equal(detHdr.flags, EnvelopeFlags.DETACHED_SIG);

    const detOut = ctai.verify({
      suite,
      policy,
      minEpoch: 5,
      senderVk: signer.vk,
      envelope: detached,
      detachedMessage: message,
      aad,
    });
    assert.equal(detOut.byteLength, 0);

    assertCtaiStatus(
      () =>
        ctai.verify({
          suite,
          policy,
          minEpoch: 5,
          senderVk: signer.vk,
          envelope: detached,
          detachedMessage: 'tampered-bytes',
          aad,
        }),
      Status.AUTHENTICATION_FAILED,
      'Detached signature rejects tampered message',
    );

    assertCtaiStatus(
      () =>
        ctai.verify({
          suite,
          policy,
          minEpoch: 5,
          senderVk: signer.vk,
          envelope: detached,
          aad,
        }),
      Status.MALFORMED_HEADER,
      'Detached signature requires detachedMessage',
    );

    // Detached signature over empty 0-byte payload
    const emptyDetached = ctai.sign({
      suite,
      policy,
      minEpoch: 5,
      senderSeed: signer.seed,
      senderEpoch: 5,
      message: new Uint8Array(0),
      aad,
      detached: true,
    });
    const emptyOut = ctai.verify({
      suite,
      policy,
      minEpoch: 5,
      senderVk: signer.vk,
      envelope: emptyDetached,
      detachedMessage: new Uint8Array(0),
      aad,
    });
    assert.equal(emptyOut.byteLength, 0);
  });

  it('supports 0x04 streaming AEAD and rejects truncation, reordering, replay, and tampering', () => {
    for (const { suite, policy } of [
      { suite: Suite.SOVEREIGN_MAX_FRODO, policy: Policy.SOVEREIGN_MAX },
      { suite: Suite.CNSA2_STRICT, policy: Policy.CNSA2_STRICT_OPT_IN },
    ]) {
      const recip = ctai.kemKeygen({ suite, epoch: 1 });
      const aad = 'stream:video-chunk-feed';

      const sealer = ctai.createStreamSealer({
        suite,
        policy,
        minEpoch: 1,
        recipientEk: recip.ek,
        aad,
      });

      const c0 = sealer.sealChunk('chunk-0|', false);
      const c1 = sealer.sealChunk('chunk-1|', false);
      const c2 = sealer.sealChunk('chunk-2-final', true);

      const c0Hdr = ctai.inspectHeader(c0);
      assert.equal(c0Hdr.suite, suite);
      assert.equal(c0Hdr.envelopeType, EnvelopeType.STREAM_CHUNK);
      assert.equal(c0Hdr.flags, EnvelopeFlags.NONE);

      // Post-final sealing is forbidden
      assertCtaiStatus(
        () => sealer.sealChunk('after-eof', true),
        Status.STREAM_STATE_VIOLATION,
        'Post-final sealChunk rejected',
      );
      sealer.close();

      // Happy path sequential open + finish
      const opener = ctai.createStreamOpener({
        suite,
        policy,
        minEpoch: 1,
        recipientSeed: recip.seed,
        recipientEpoch: 1,
        aad,
      });
      const out =
        decoder.decode(opener.openChunk(c0)) +
        decoder.decode(opener.openChunk(c1)) +
        decoder.decode(opener.openChunk(c2));
      opener.finish();
      opener.close();
      assert.equal(out, 'chunk-0|chunk-1|chunk-2-final');

      // Silent truncation rejection (premature finish after chunk 0)
      const truncOpener = ctai.createStreamOpener({
        suite,
        policy,
        minEpoch: 1,
        recipientSeed: recip.seed,
        recipientEpoch: 1,
        aad,
      });
      truncOpener.openChunk(c0);
      assertCtaiStatus(
        () => truncOpener.finish(),
        Status.STREAM_STATE_VIOLATION,
        'Truncated stream finish() rejected',
      );
      truncOpener.close();

      // Reorder rejection (chunk 1 before chunk 0) and replay rejection
      const reorderOpener = ctai.createStreamOpener({
        suite,
        policy,
        minEpoch: 1,
        recipientSeed: recip.seed,
        recipientEpoch: 1,
        aad,
      });
      assertCtaiStatus(
        () => reorderOpener.openChunk(c1),
        Status.STREAM_STATE_VIOLATION,
        'Out-of-order chunk 1 before chunk 0 rejected',
      );
      reorderOpener.openChunk(c0);
      assertCtaiStatus(
        () => reorderOpener.openChunk(c0),
        Status.STREAM_STATE_VIOLATION,
        'Replayed chunk 0 rejected',
      );

      // Tampered chunk rejected with AUTHENTICATION_FAILED
      const tamperedC1 = c1.slice();
      tamperedC1[tamperedC1.length - 1] ^= 0x01;
      assertCtaiStatus(
        () => reorderOpener.openChunk(tamperedC1),
        Status.AUTHENTICATION_FAILED,
        'Tampered stream chunk rejected',
      );
      reorderOpener.close();
    }
  });

  it('rejects malformed envelopes in inspectHeader and closed stream handles', () => {
    assertCtaiStatus(
      () => ctai.inspectHeader(new Uint8Array([1, 2, 3, 4])),
      Status.MALFORMED_HEADER,
      'Short header rejected',
    );
    assertCtaiStatus(
      () => ctai.inspectHeader(new Uint8Array(32)),
      Status.MALFORMED_HEADER,
      'Zeroed header rejected',
    );

    const recip = ctai.kemKeygen({ suite: Suite.INTEROP_XWING, epoch: 1 });
    const sealer = ctai.createStreamSealer({
      suite: Suite.INTEROP_XWING,
      policy: Policy.INTEROP_XWING,
      recipientEk: recip.ek,
    });
    sealer.close();
    sealer.close(); // idempotent
    assertCtaiStatus(
      () => sealer.sealChunk('x', true),
      Status.STREAM_STATE_VIOLATION,
      'Closed sealer rejects sealChunk',
    );
  });

  it('rejects requireSenderSignature: true on createStreamSealer and createStreamOpener with POLICY_VIOLATION', () => {
    const recip = ctai.kemKeygen({ suite: Suite.INTEROP_XWING, epoch: 1 });

    assertCtaiStatus(
      () =>
        ctai.createStreamSealer({
          suite: Suite.INTEROP_XWING,
          policy: Policy.INTEROP_XWING,
          minEpoch: 1,
          requireSenderSignature: true,
          recipientEk: recip.ek,
          aad: 'stream-aad',
        }),
      Status.POLICY_VIOLATION,
      'createStreamSealer with requireSenderSignature: true',
    );

    assertCtaiStatus(
      () =>
        ctai.createStreamOpener({
          suite: Suite.INTEROP_XWING,
          policy: Policy.INTEROP_XWING,
          minEpoch: 1,
          requireSenderSignature: true,
          recipientSeed: recip.seed,
          recipientEpoch: 1,
          aad: 'stream-aad',
        }),
      Status.POLICY_VIOLATION,
      'createStreamOpener with requireSenderSignature: true',
    );

    // Explicit false succeeds normally
    const sealer = ctai.createStreamSealer({
      suite: Suite.INTEROP_XWING,
      policy: Policy.INTEROP_XWING,
      minEpoch: 1,
      requireSenderSignature: false,
      recipientEk: recip.ek,
    });
    const chunk = sealer.sealChunk('ok', true);
    sealer.close();

    const opener = ctai.createStreamOpener({
      suite: Suite.INTEROP_XWING,
      policy: Policy.INTEROP_XWING,
      minEpoch: 1,
      requireSenderSignature: false,
      recipientSeed: recip.seed,
    });
    assert.equal(decoder.decode(opener.openChunk(chunk)), 'ok');
    opener.finish();
    opener.close();
  });

  it('supports file:// URL strings, data: URLs, and avoids static out-of-package URL literals', async () => {
    const wasmUrl = new URL('../../../target/wasm32-unknown-unknown/release/ctai_wasm.wasm', import.meta.url);

    // file:// URL string
    const fromFileHref = await initCtai(wasmUrl.href);
    assert.equal(fromFileHref.version, ctai.version);

    // file:// URL object
    const fromFileUrl = await initCtai(wasmUrl);
    assert.equal(fromFileUrl.version, ctai.version);

    // data:application/wasm;base64,... URL string
    const bytes = await readFile(wasmUrl);
    const dataUrl = `data:application/wasm;base64,${Buffer.from(bytes).toString('base64')}`;
    const fromDataUrl = await initCtai(dataUrl);
    assert.equal(fromDataUrl.version, ctai.version);

    // Bundler safety: ensure src/index.mjs contains no static new URL('../../../target/...', import.meta.url)
    const sdkSrc = await readFile(new URL('../src/index.mjs', import.meta.url), 'utf8');
    assert.equal(sdkSrc.includes('../../../target/'), false);
    assert.match(sdkSrc, /@vite-ignore/);
    assert.match(sdkSrc, /webpackIgnore:\s*true/);
  });

  it('provides zeroize(), KemKeypair/SigKeypair .zeroize(), and wipes string temporaries in finally', () => {
    const scratch = new Uint8Array([1, 2, 3, 4, 5]);
    zeroize(scratch);
    assert.deepEqual(scratch, new Uint8Array(5));
    assertCtaiStatus(() => zeroize('bad'), Status.INVALID_ARGUMENT, 'zeroize rejects non-Uint8Array');

    const kp = ctai.kemKeygen({ suite: Suite.INTEROP_XWING, epoch: 2 });
    const skp = ctai.sigKeygen({ suite: Suite.INTEROP_XWING, epoch: 2 });
    const ekCopy = kp.ek.slice();
    const vkCopy = skp.vk.slice();
    assert.ok(kp.seed.some((b) => b !== 0));
    assert.ok(skp.seed.some((b) => b !== 0));

    kp.zeroize();
    skp.zeroize();
    assert.deepEqual(kp.seed, new Uint8Array(SEED_BYTES));
    assert.deepEqual(skp.seed, new Uint8Array(SEED_BYTES));
    assert.deepEqual(kp.ek, ekCopy);
    assert.deepEqual(skp.vk, vkCopy);

    // Verify temporary Uint8Arrays created by textEncoder.encode() for strings are wiped in finally
    const target = ctai.kemKeygen({ suite: Suite.INTEROP_XWING, epoch: 1 });
    const signer = ctai.sigKeygen({ suite: Suite.INTEROP_XWING, epoch: 1 });
    const captured = [];
    const origEncode = TextEncoder.prototype.encode;
    TextEncoder.prototype.encode = function encodeSpy(input) {
      const out = origEncode.call(this, input);
      captured.push(out);
      return out;
    };
    try {
      const env = ctai.seal({
        suite: Suite.INTEROP_XWING,
        policy: Policy.INTEROP_XWING,
        recipientEk: target.ek,
        plaintext: 'sensitive-seal-plaintext',
        aad: 'seal-aad-str',
      });
      assert.ok(env.byteLength > 0);

      // Even when an operation fails, string temporaries are wiped
      assertCtaiStatus(
        () =>
          ctai.seal({
            suite: Suite.INTEROP_XWING,
            policy: Policy.SOVEREIGN_MAX,
            recipientEk: target.ek,
            plaintext: 'sensitive-failing-plaintext',
          }),
        Status.POLICY_VIOLATION,
        'Failing seal still wipes string temp',
      );

      ctai.multiSeal({
        suite: Suite.INTEROP_XWING,
        policy: Policy.INTEROP_XWING,
        recipientEks: [target.ek],
        plaintext: 'sensitive-multi-plaintext',
      });

      ctai.sign({
        suite: Suite.INTEROP_XWING,
        policy: Policy.INTEROP_XWING,
        senderSeed: signer.seed,
        message: 'sensitive-sign-message',
      });

      const ss = ctai.createStreamSealer({
        suite: Suite.INTEROP_XWING,
        policy: Policy.INTEROP_XWING,
        recipientEk: target.ek,
      });
      try {
        ss.sealChunk('sensitive-chunk-plaintext', true);
      } finally {
        ss.close();
      }
    } finally {
      TextEncoder.prototype.encode = origEncode;
      target.zeroize();
      signer.zeroize();
    }

    assert.ok(captured.length >= 6);
    for (const buf of captured) {
      assert.ok(buf.every((b) => b === 0), 'Temporary string-encoded buffer was not zeroized');
    }
  });

  it('early-rejects recipientEks.length > 64 in multiSeal and defaults recipientEpoch to minEpoch', () => {
    // Length > 64 rejected before element iteration/packing with MALFORMED_HEADER
    const tooMany = new Array(65);
    assertCtaiStatus(
      () =>
        ctai.multiSeal({
          suite: Suite.INTEROP_XWING,
          policy: Policy.INTEROP_XWING,
          recipientEks: tooMany,
          plaintext: 'too-many-recipients',
        }),
      Status.MALFORMED_HEADER,
      'multiSeal rejects > 64 recipients early',
    );

    // recipientEpoch defaults to minEpoch across open, multiOpen, and createStreamOpener
    const bob = ctai.kemKeygen({ suite: Suite.INTEROP_XWING, epoch: 5 });
    const alice = ctai.sigKeygen({ suite: Suite.INTEROP_XWING, epoch: 5 });

    const singleEnv = ctai.seal({
      suite: Suite.INTEROP_XWING,
      policy: Policy.INTEROP_XWING,
      minEpoch: 5,
      requireSenderSignature: true,
      recipientEk: bob.ek,
      senderSeed: alice.seed,
      plaintext: 'epoch-5-single',
    });
    const singleOut = ctai.open({
      suite: Suite.INTEROP_XWING,
      policy: Policy.INTEROP_XWING,
      minEpoch: 5,
      requireSenderSignature: true,
      recipientSeed: bob.seed,
      expectedSenderVk: alice.vk,
      envelope: singleEnv,
    });
    assert.equal(decoder.decode(singleOut), 'epoch-5-single');

    const multiEnv = ctai.multiSeal({
      suite: Suite.INTEROP_XWING,
      policy: Policy.INTEROP_XWING,
      minEpoch: 5,
      requireSenderSignature: true,
      recipientEks: [bob.ek],
      senderSeed: alice.seed,
      plaintext: 'epoch-5-multi',
    });
    const multiOut = ctai.multiOpen({
      suite: Suite.INTEROP_XWING,
      policy: Policy.INTEROP_XWING,
      minEpoch: 5,
      requireSenderSignature: true,
      recipientSeed: bob.seed,
      expectedSenderVk: alice.vk,
      envelope: multiEnv,
    });
    assert.equal(decoder.decode(multiOut), 'epoch-5-multi');

    const ss = ctai.createStreamSealer({
      suite: Suite.INTEROP_XWING,
      policy: Policy.INTEROP_XWING,
      minEpoch: 5,
      recipientEk: bob.ek,
    });
    const chunk = ss.sealChunk('epoch-5-stream', true);
    ss.close();

    const so = ctai.createStreamOpener({
      suite: Suite.INTEROP_XWING,
      policy: Policy.INTEROP_XWING,
      minEpoch: 5,
      recipientSeed: bob.seed,
    });
    assert.equal(decoder.decode(so.openChunk(chunk)), 'epoch-5-stream');
    so.finish();
    so.close();
  });

  it('exposes Status.BUFFER_TOO_SMALL (-12) and statusMessage', () => {
    assert.equal(Status.BUFFER_TOO_SMALL, -12);
    assert.match(statusMessage(Status.BUFFER_TOO_SMALL), /buffer/i);
    const err = new CtaiError(Status.BUFFER_TOO_SMALL);
    assert.equal(err.code, -12);
    assert.equal(err.statusName, 'BUFFER_TOO_SMALL');
  });

  it('supports cached ExpandedKemKey (incl. cached Matrix A) and PreparedSigKey across seal/open/multiOpen/sign', () => {
    const matrix = [
      { suite: Suite.SOVEREIGN_MAX_FRODO, policy: Policy.SOVEREIGN_MAX, cacheMatrixA: true, name: '0x0102-cachedA' },
      { suite: Suite.SOVEREIGN_MAX_FRODO, policy: Policy.SOVEREIGN_MAX, cacheMatrixA: false, name: '0x0102-plain' },
      { suite: Suite.INTEROP_XWING, policy: Policy.INTEROP_XWING, cacheMatrixA: false, name: '0x0201' },
      { suite: Suite.INTEROP_XWING, policy: Policy.INTEROP_XWING, cacheMatrixA: true, name: '0x0201-cachedA-noop' },
      { suite: Suite.CNSA2_STRICT, policy: Policy.CNSA2_STRICT_OPT_IN, cacheMatrixA: false, name: '0x0301' },
    ];

    for (const { suite, policy, cacheMatrixA, name } of matrix) {
      const bob = ctai.kemKeygen({ suite, epoch: 4 });
      const eve = ctai.kemKeygen({ suite, epoch: 4 });
      const alice = ctai.sigKeygen({ suite, epoch: 4 });

      const bobExpanded = ctai.expandKemKey({
        seed: bob.seed,
        suite,
        epoch: 4,
        cacheMatrixA,
      });
      const eveExpanded = ctai.expandKemKey(eve);
      const alicePrepared = ctai.prepareSigKey(alice);

      assert.equal(bobExpanded.suite, suite);
      assert.equal(bobExpanded.epoch, 4);
      assert.equal(alicePrepared.suite, suite);
      assert.equal(alicePrepared.epoch, 4);

      const pt = encoder.encode(`cached-${name}-payload`);
      const aad = `aad-${name}`;

      try {
        // SingleRecip StE using prepared sig key + expanded KEM key
        const env = ctai.sealPrepared({
          senderKey: alicePrepared,
          policy,
          minEpoch: 4,
          requireSenderSignature: true,
          recipientEk: bob.ek,
          plaintext: pt,
          aad,
        });

        const opened = ctai.openExpanded({
          recipientKey: bobExpanded,
          policy,
          minEpoch: 4,
          requireSenderSignature: true,
          expectedSenderVk: alice.vk,
          envelope: env,
          aad,
        });
        assert.deepEqual(opened, pt);

        // Tampered AAD fails closed
        assertCtaiStatus(
          () =>
            ctai.openExpanded({
              recipientKey: bobExpanded,
              policy,
              minEpoch: 4,
              requireSenderSignature: true,
              expectedSenderVk: alice.vk,
              envelope: env,
              aad: 'tampered',
            }),
          Status.AUTHENTICATION_FAILED,
          `${name} openExpanded tampered AAD`,
        );

        // MultiRecip open with expanded KEM key (for suites allowing MultiRecip)
        if (suite !== Suite.CNSA2_STRICT) {
          const menv = ctai.multiSeal({
            suite,
            policy,
            minEpoch: 4,
            requireSenderSignature: true,
            recipientEks: [bob.ek],
            mode: RecipientMode.ANONYMOUS,
            senderSeed: alice.seed,
            senderEpoch: 4,
            plaintext: pt,
            aad,
          });
          const mopened = ctai.multiOpenExpanded({
            recipientKey: bobExpanded,
            policy,
            minEpoch: 4,
            requireSenderSignature: true,
            expectedSenderVk: alice.vk,
            envelope: menv,
            aad,
          });
          assert.deepEqual(mopened, pt);

          assertCtaiStatus(
            () =>
              ctai.multiOpenExpanded({
                recipientKey: eveExpanded,
                policy,
                minEpoch: 4,
                requireSenderSignature: true,
                expectedSenderVk: alice.vk,
                envelope: menv,
                aad,
              }),
            Status.AUTHENTICATION_FAILED,
            `${name} multiOpenExpanded outsider`,
          );
        }

        // Attached & detached signPrepared + verify
        const attached = ctai.signPrepared({
          senderKey: alicePrepared,
          policy,
          minEpoch: 4,
          message: pt,
          aad,
          detached: false,
        });
        assert.deepEqual(
          ctai.verify({
            suite,
            policy,
            minEpoch: 4,
            senderVk: alice.vk,
            envelope: attached,
            aad,
          }),
          pt,
        );

        const detached = ctai.signPrepared({
          senderKey: alicePrepared,
          policy,
          minEpoch: 4,
          message: pt,
          aad,
          detached: true,
        });
        const detVerified = ctai.verify({
          suite,
          policy,
          minEpoch: 4,
          senderVk: alice.vk,
          envelope: detached,
          detachedMessage: pt,
          aad,
        });
        assert.equal(detVerified.byteLength, 0);
      } finally {
        const disposeSym = Symbol.dispose ?? Symbol.for('Symbol.dispose');
        bobExpanded[disposeSym]();
        bobExpanded.close(); // idempotent
        eveExpanded.close();
        alicePrepared[disposeSym]();
        alicePrepared.close(); // idempotent
        bob.zeroize();
        eve.zeroize();
        alice.zeroize();
      }

      // Closed handles must reject further operations
      assertCtaiStatus(
        () =>
          ctai.openExpanded({
            recipientKey: bobExpanded,
            policy,
            minEpoch: 4,
            envelope: new Uint8Array(16),
          }),
        Status.INVALID_ARGUMENT,
        `${name} closed ExpandedKemKey rejected`,
      );
      assertCtaiStatus(
        () =>
          ctai.sealPrepared({
            senderKey: alicePrepared,
            policy,
            minEpoch: 4,
            recipientEk: bob.ek,
            plaintext: 'x',
          }),
        Status.INVALID_ARGUMENT,
        `${name} closed PreparedSigKey rejected`,
      );
    }
  });

  it('supports streamOpenerNewExpanded even when ExpandedKemKey is closed before chunk 0', () => {
    const suite = Suite.INTEROP_XWING;
    const policy = Policy.INTEROP_XWING;
    const aad = 'expanded-stream-aad';

    const bob = ctai.kemKeygen({ suite, epoch: 2 });
    const expanded = ctai.expandKemKey(bob);

    // Policy rejects requireSenderSignature: true on streamOpenerNewExpanded
    assertCtaiStatus(
      () =>
        ctai.streamOpenerNewExpanded({
          recipientKey: expanded,
          policy,
          minEpoch: 2,
          requireSenderSignature: true,
          aad,
        }),
      Status.POLICY_VIOLATION,
      'streamOpenerNewExpanded rejects requireSenderSignature: true',
    );

    const sealer = ctai.createStreamSealer({
      suite,
      policy,
      minEpoch: 2,
      recipientEk: bob.ek,
      aad,
    });
    const c0 = sealer.sealChunk('alpha-', false);
    const c1 = sealer.sealChunk(new Uint8Array(0), false);
    const c2 = sealer.sealChunk('omega', true);
    sealer.close();

    const opener = ctai.streamOpenerNewExpanded({
      recipientKey: expanded,
      policy,
      minEpoch: 2,
      aad,
    });

    // Free ExpandedKemKey BEFORE opening chunk 0 — must remain 100% memory-safe!
    expanded.close();
    bob.zeroize();

    const p0 = opener.openChunk(c0);
    const p1 = opener.openChunk(c1);
    const p2 = opener.openChunk(c2);
    opener.finish();
    opener.close();

    assert.equal(decoder.decode(p0), 'alpha-');
    assert.equal(p1.byteLength, 0);
    assert.equal(decoder.decode(p2), 'omega');
  });

  it('streams via 64 KiB scratch buffer (_into), handles oversized fallback, and returns BUFFER_TOO_SMALL on undersized _into', async () => {
    // 1. High-level SDK streaming across 0 B, medium (16 KiB scratch path), and large (48 KiB fallback path)
    const suite = Suite.INTEROP_XWING;
    const policy = Policy.INTEROP_XWING;
    const aad = 'scratch-and-fallback-aad';
    const bob = ctai.kemKeygen({ suite, epoch: 1 });

    const chunk16k = new Uint8Array(16_384);
    for (let i = 0; i < chunk16k.length; i += 1) {
      chunk16k[i] = (i * 31) & 0xff;
    }
    const chunk48k = new Uint8Array(49_152);
    for (let i = 0; i < chunk48k.length; i += 1) {
      chunk48k[i] = (i * 17 + 7) & 0xff;
    }

    const sealer = ctai.createStreamSealer({
      suite,
      policy,
      minEpoch: 1,
      recipientEk: bob.ek,
      aad,
    });
    const w0 = sealer.sealChunk(chunk16k, false);
    const w1 = sealer.sealChunk(new Uint8Array(0), false);
    const w2 = sealer.sealChunk(chunk48k, false);
    const w3 = sealer.sealChunk('tail-string', true);
    sealer.close();

    const opener = ctai.createStreamOpener({
      suite,
      policy,
      minEpoch: 1,
      recipientSeed: bob.seed,
      recipientEpoch: 1,
      aad,
    });
    assert.deepEqual(opener.openChunk(w0), chunk16k);
    assert.equal(opener.openChunk(w1).byteLength, 0);
    assert.deepEqual(opener.openChunk(w2), chunk48k);
    assert.equal(decoder.decode(opener.openChunk(w3)), 'tail-string');
    opener.finish();
    opener.close();
    bob.zeroize();

    // 2. Direct WASM ABI verification for scratch buffer, zeroize, _into, BUFFER_TOO_SMALL,
    // and CtaiDrbg (v1.0 per-draw) vs. CtaiFastDrbg (v0.3 amortized) host CSPRNG behavior
    const wasmUrl = new URL('../../../target/wasm32-unknown-unknown/release/ctai_wasm.wasm', import.meta.url);
    const wasmBytes = await readFile(wasmUrl);
    let randomCalls = 0;
    let rawMem = null;
    const { instance } = await WebAssembly.instantiate(wasmBytes, {
      env: {
        ctai_get_random(ptr, len) {
          randomCalls += 1;
          const view = new Uint8Array(rawMem.buffer, ptr >>> 0, len >>> 0);
          globalThis.crypto.getRandomValues(view);
          return Status.OK;
        },
      },
    });
    const exp = instance.exports;
    rawMem = exp.memory;

    // Persistent 64 KiB scratch buffer & zeroization
    const scratchPtr = exp.ctai_wasm_scratch_ptr() >>> 0;
    const scratchLen = exp.ctai_wasm_scratch_len() >>> 0;
    assert.ok(scratchPtr > 0);
    assert.equal(scratchLen, 65_536);
    assert.equal(exp.ctai_wasm_scratch_ptr() >>> 0, scratchPtr);

    new Uint8Array(rawMem.buffer, scratchPtr, scratchLen).fill(0x5a);
    exp.ctai_wasm_scratch_zeroize();
    assert.ok(
      new Uint8Array(rawMem.buffer, scratchPtr, scratchLen).every((b) => b === 0),
      'ctai_wasm_scratch_zeroize must wipe all 65,536 bytes',
    );

    // Per-draw CtaiDrbg (v1.0): 5 consecutive keygens seed WASM_V1_DRBG once (2 reads)
    // and mix 32 B fresh host entropy on every draw (2 + 5 = 7 total reads; +1 per draw).
    const callsBefore = randomCalls;
    const seedPtr = exp.ctai_wasm_alloc(64) >>> 0;
    const slots = exp.ctai_wasm_alloc(12) >>> 0;
    let ekPtr = 0;
    let ekLen = 0;
    let callsAfterFirst = 0;
    for (let i = 0; i < 5; i += 1) {
      assert.equal(exp.ctai_wasm_kem_keygen(Suite.INTEROP_XWING, 1, seedPtr, slots, slots + 4), Status.OK);
      if (i === 0) {
        callsAfterFirst = randomCalls;
      }
      const dv = new DataView(rawMem.buffer);
      const p = dv.getUint32(slots, true);
      const l = dv.getUint32(slots + 4, true);
      if (i === 4) {
        ekPtr = p;
        ekLen = l;
      } else {
        exp.ctai_wasm_dealloc_zeroize(p, l);
      }
    }
    assert.equal(callsAfterFirst - callsBefore, 3, 'First v1.0 keygen seeds CtaiDrbg (2) and mixes fresh entropy (1)');
    assert.equal(randomCalls - callsBefore, 7, 'CtaiDrbg must mix fresh host CSPRNG entropy on every v1.0 draw');
    assert.equal(randomCalls - callsAfterFirst, 4, 'Each subsequent v1.0 draw must make 1 host CSPRNG call');

    // Amortized CtaiFastDrbg (v0.3): 5 consecutive 0x05 session initiations (< 4 KiB total RNG)
    // seed WASM_FAST_DRBG once (2 reads) and fill the 4 KiB buffer once (3 reads total, 0 on calls 2..5).
    const fastBefore = randomCalls;
    let fastAfterFirst = 0;
    for (let i = 0; i < 5; i += 1) {
      assert.equal(
        exp.ctai_wasm_session_initiate(
          Suite.INTEROP_XWING,
          Policy.INTEROP_XWING,
          1,
          0,
          ekPtr,
          ekLen,
          0,
          0,
          slots + 8,
          slots,
          slots + 4,
        ),
        Status.OK,
      );
      if (i === 0) {
        fastAfterFirst = randomCalls;
      }
      const dv = new DataView(rawMem.buffer);
      const helloPtr = dv.getUint32(slots, true);
      const helloLen = dv.getUint32(slots + 4, true);
      const pendHandle = dv.getUint32(slots + 8, true);
      assert.ok(pendHandle > 0);
      exp.ctai_wasm_free_buf(helloPtr, helloLen);
      assert.equal(exp.ctai_wasm_session_pending_free(pendHandle), Status.OK);
    }
    assert.equal(randomCalls - fastBefore, 3, 'CtaiFastDrbg should amortize host CSPRNG across 4 KiB buffer on v0.3 paths');
    assert.equal(randomCalls, fastAfterFirst, 'Subsequent v0.3 draws within 4 KiB buffer must make 0 host CSPRNG calls');

    // Create sealer & test BUFFER_TOO_SMALL + scratch _into roundtrip
    const sealerH = exp.ctai_wasm_stream_sealer_new(
      Suite.INTEROP_XWING,
      Policy.INTEROP_XWING,
      1,
      0,
      ekPtr,
      ekLen,
      0,
      0,
      slots + 8,
    ) >>> 0;
    assert.ok(sealerH > 0);
    assert.equal(new DataView(rawMem.buffer).getInt32(slots + 8, true), Status.OK);

    const ptBytes = encoder.encode('wasm-into-buffer-too-small-check');
    const inPtr = scratchPtr + 8;
    const outPtr = scratchPtr + 8 + ptBytes.byteLength;
    new Uint8Array(rawMem.buffer, inPtr, ptBytes.byteLength).set(ptBytes);

    // Undersized outCap (8 bytes) -> BUFFER_TOO_SMALL (-12) + exact required len in scratchPtr
    const rcSmallSeal = exp.ctai_wasm_stream_sealer_seal_chunk_into(
      sealerH,
      inPtr,
      ptBytes.byteLength,
      1,
      outPtr,
      8,
      scratchPtr,
    );
    assert.equal(rcSmallSeal, Status.BUFFER_TOO_SMALL);
    const neededSeal = new DataView(rawMem.buffer).getUint32(scratchPtr, true);
    assert.ok(neededSeal > ptBytes.byteLength);

    // Retry immediately with full scratch capacity -> succeeds because state did not advance
    const outCap = scratchLen - 8 - ptBytes.byteLength;
    const rcSeal = exp.ctai_wasm_stream_sealer_seal_chunk_into(
      sealerH,
      inPtr,
      ptBytes.byteLength,
      1,
      outPtr,
      outCap,
      scratchPtr,
    );
    assert.equal(rcSeal, Status.OK);
    const writtenSeal = new DataView(rawMem.buffer).getUint32(scratchPtr, true);
    assert.equal(writtenSeal, neededSeal);
    const sealedChunk = new Uint8Array(rawMem.buffer, outPtr, writtenSeal).slice();
    exp.ctai_wasm_scratch_zeroize();
    exp.ctai_wasm_stream_sealer_free(sealerH);

    // Open via _into: test BUFFER_TOO_SMALL first, then succeed
    const openerH = exp.ctai_wasm_stream_opener_new(
      Suite.INTEROP_XWING,
      Policy.INTEROP_XWING,
      1,
      0,
      seedPtr,
      1,
      0,
      0,
      slots + 8,
    ) >>> 0;
    assert.ok(openerH > 0);

    const openInPtr = scratchPtr + 8;
    const openOutPtr = scratchPtr + 8 + sealedChunk.byteLength;
    new Uint8Array(rawMem.buffer, openInPtr, sealedChunk.byteLength).set(sealedChunk);

    const rcSmallOpen = exp.ctai_wasm_stream_opener_open_chunk_into(
      openerH,
      openInPtr,
      sealedChunk.byteLength,
      openOutPtr,
      4,
      scratchPtr,
    );
    assert.equal(rcSmallOpen, Status.BUFFER_TOO_SMALL);
    assert.equal(new DataView(rawMem.buffer).getUint32(scratchPtr, true), ptBytes.byteLength);

    const rcOpen = exp.ctai_wasm_stream_opener_open_chunk_into(
      openerH,
      openInPtr,
      sealedChunk.byteLength,
      openOutPtr,
      scratchLen - 8 - sealedChunk.byteLength,
      scratchPtr,
    );
    assert.equal(rcOpen, Status.OK);
    const writtenOpen = new DataView(rawMem.buffer).getUint32(scratchPtr, true);
    assert.equal(writtenOpen, ptBytes.byteLength);
    assert.deepEqual(new Uint8Array(rawMem.buffer, openOutPtr, writtenOpen), ptBytes);

    assert.equal(exp.ctai_wasm_stream_opener_finish(openerH), Status.OK);
    exp.ctai_wasm_stream_opener_free(openerH);
    exp.ctai_wasm_scratch_zeroize();
    exp.ctai_wasm_dealloc_zeroize(ekPtr, ekLen);
    exp.ctai_wasm_dealloc_zeroize(seedPtr, 64);
    exp.ctai_wasm_dealloc_zeroize(slots, 12);
  });

  it('proves StreamSealer.sealChunk and StreamOpener.openChunk make zero per-chunk WASM heap allocs on scratch fast path and zeroize scratch in finally', async () => {
    const wasmUrl = new URL('../../../target/wasm32-unknown-unknown/release/ctai_wasm.wasm', import.meta.url);
    const wasmBytes = await readFile(wasmUrl);

    let allocCount = 0;
    let deallocCount = 0;
    let scratchZeroizeCount = 0;
    let capturedExports = null;

    const origInstantiate = WebAssembly.instantiate;
    WebAssembly.instantiate = async function spyInstantiate(src, importObj) {
      const result = await origInstantiate.call(this, src, importObj);
      const rawExports = result.instance.exports;
      capturedExports = rawExports;
      const wrappedExports = {
        ...rawExports,
        ctai_wasm_alloc: (...args) => {
          allocCount += 1;
          return rawExports.ctai_wasm_alloc(...args);
        },
        ctai_wasm_dealloc_zeroize: (...args) => {
          deallocCount += 1;
          return rawExports.ctai_wasm_dealloc_zeroize(...args);
        },
        ctai_wasm_scratch_zeroize: (...args) => {
          scratchZeroizeCount += 1;
          return rawExports.ctai_wasm_scratch_zeroize(...args);
        },
      };
      return {
        module: result.module,
        instance: Object.create(WebAssembly.Instance.prototype, {
          exports: { value: wrappedExports, enumerable: true },
        }),
      };
    };

    let spyClient;
    try {
      spyClient = await initCtai(wasmBytes);
    } finally {
      WebAssembly.instantiate = origInstantiate;
    }

    const bob = spyClient.kemKeygen({ suite: Suite.INTEROP_XWING, epoch: 1 });
    const sealer = spyClient.createStreamSealer({
      suite: Suite.INTEROP_XWING,
      policy: Policy.INTEROP_XWING,
      minEpoch: 1,
      recipientEk: bob.ek,
      aad: 'zero-alloc-stream',
    });
    const opener = spyClient.createStreamOpener({
      suite: Suite.INTEROP_XWING,
      policy: Policy.INTEROP_XWING,
      minEpoch: 1,
      recipientSeed: bob.seed,
      recipientEpoch: 1,
      aad: 'zero-alloc-stream',
    });

    const scratchPtr = capturedExports.ctai_wasm_scratch_ptr() >>> 0;
    const scratchLen = capturedExports.ctai_wasm_scratch_len() >>> 0;
    const assertScratchZeroed = (label) => {
      const view = new Uint8Array(capturedExports.memory.buffer, scratchPtr, scratchLen);
      assert.ok(view.every((b) => b === 0), `${label}: scratch buffer was not zeroized`);
    };

    try {
      // Reset counters before hot-path chunk sealing/opening
      allocCount = 0;
      deallocCount = 0;
      scratchZeroizeCount = 0;

      const payload0 = new Uint8Array(4096).fill(0x42);
      const c0 = sealer.sealChunk(payload0, false);
      const c1 = sealer.sealChunk('second-scratch-chunk', true);

      assert.equal(allocCount, 0, 'sealChunk fast path must make 0 ctai_wasm_alloc calls');
      assert.equal(deallocCount, 0, 'sealChunk fast path must make 0 ctai_wasm_dealloc_zeroize calls');
      assert.equal(scratchZeroizeCount, 2, 'sealChunk fast path must zeroize scratch on every call');
      assertScratchZeroed('after sealChunk');

      // Open both chunks with zero WASM heap allocations
      allocCount = 0;
      deallocCount = 0;
      scratchZeroizeCount = 0;

      assert.deepEqual(opener.openChunk(c0), payload0);

      // Tampered chunk must still wipe scratch in finally
      const badC1 = c1.slice();
      badC1[badC1.length - 1] ^= 0xff;
      assertCtaiStatus(
        () => opener.openChunk(badC1),
        Status.AUTHENTICATION_FAILED,
        'Tampered chunk fails closed',
      );
      assertScratchZeroed('after failed openChunk');

      assert.equal(decoder.decode(opener.openChunk(c1)), 'second-scratch-chunk');
      assert.equal(allocCount, 0, 'openChunk fast path must make 0 ctai_wasm_alloc calls');
      assert.equal(deallocCount, 0, 'openChunk fast path must make 0 ctai_wasm_dealloc_zeroize calls');
      assert.equal(scratchZeroizeCount, 3, 'openChunk must zeroize scratch on both success and failure');
      assertScratchZeroed('after openChunk');
      opener.finish();

      // Cross-client ExpandedKemKey handle isolation
      const foreignKey = spyClient.expandKemKey(bob);
      try {
        assertCtaiStatus(
          () =>
            ctai.openExpanded({
              recipientKey: foreignKey,
              policy: Policy.INTEROP_XWING,
              envelope: new Uint8Array(16),
            }),
          Status.INVALID_ARGUMENT,
          'Cross-client ExpandedKemKey must be rejected',
        );
      } finally {
        foreignKey.close();
      }
    } finally {
      sealer.close();
      opener.close();
      bob.zeroize();
    }
  });

  it('supports 0x0112, 0x0113, and 0x0114 with policy enforcement and cached Matrix A', () => {
    const cases = [
      { suite: Suite.SOVEREIGN_TURBO_MRAE, policy: Policy.SOVEREIGN_MAX, name: '0x0112' },
      { suite: Suite.SOVEREIGN_TURBO_SW_MRAE, policy: Policy.SOVEREIGN_MAX, name: '0x0113' },
      { suite: Suite.SOVEREIGN_STREAM_AEGIS, policy: Policy.SOVEREIGN_STREAM_HFT, name: '0x0114' },
    ];

    for (const { suite, policy, name } of cases) {
      const bob = ctai.kemKeygen({ suite, epoch: 3 });
      const alice = ctai.sigKeygen({ suite, epoch: 3 });
      const pt = encoder.encode(`hft-payload-${name}`);
      const aad = `hft-aad-${name}`;

      try {
        // Policy.SOVEREIGN_MAX must reject non-MRAE 0x0114 on seal and streaming
        if (suite === Suite.SOVEREIGN_STREAM_AEGIS) {
          assertCtaiStatus(
            () =>
              ctai.seal({
                suite,
                policy: Policy.SOVEREIGN_MAX,
                minEpoch: 3,
                recipientEk: bob.ek,
                plaintext: pt,
                aad,
              }),
            Status.POLICY_VIOLATION,
            'SOVEREIGN_MAX rejects 0x0114 seal',
          );
          assertCtaiStatus(
            () =>
              ctai.createStreamSealer({
                suite,
                policy: Policy.SOVEREIGN_MAX,
                minEpoch: 3,
                recipientEk: bob.ek,
                aad,
              }),
            Status.POLICY_VIOLATION,
            'SOVEREIGN_MAX rejects 0x0114 createStreamSealer',
          );
        }

        // Expand with cached FrodoKEM-1344 Matrix A
        const bobCached = ctai.expandKemKey({
          seed: bob.seed,
          suite,
          epoch: 3,
          cacheMatrixA: true,
        });
        const alicePrepared = ctai.prepareSigKey(alice);

        try {
          const env = ctai.sealPrepared({
            senderKey: alicePrepared,
            policy,
            minEpoch: 3,
            requireSenderSignature: true,
            recipientEk: bob.ek,
            plaintext: pt,
            aad,
          });
          const hdr = ctai.inspectHeader(env);
          assert.equal(hdr.suite, suite);
          assert.equal(hdr.envelopeType, EnvelopeType.SINGLE_RECIP);
          assert.equal(hdr.flags, EnvelopeFlags.ATTACHED_SIG);

          assert.deepEqual(
            ctai.openExpanded({
              recipientKey: bobCached,
              policy,
              minEpoch: 3,
              requireSenderSignature: true,
              expectedSenderVk: alice.vk,
              envelope: env,
              aad,
            }),
            pt,
          );

          if (suite === Suite.SOVEREIGN_STREAM_AEGIS) {
            assertCtaiStatus(
              () =>
                ctai.openExpanded({
                  recipientKey: bobCached,
                  policy: Policy.SOVEREIGN_MAX,
                  minEpoch: 3,
                  requireSenderSignature: true,
                  expectedSenderVk: alice.vk,
                  envelope: env,
                  aad,
                }),
              Status.POLICY_VIOLATION,
              'SOVEREIGN_MAX rejects opening 0x0114 envelope',
            );
          }

          // Streaming roundtrip using cached Matrix A opener handle
          const sealer = ctai.createStreamSealer({
            suite,
            policy,
            minEpoch: 3,
            recipientEk: bob.ek,
            aad,
          });
          const c0 = sealer.sealChunk('frame-0|', false);
          const c1 = sealer.sealChunk('frame-1', true);
          sealer.close();

          const opener = ctai.streamOpenerNewExpanded({
            recipientKey: bobCached,
            policy,
            minEpoch: 3,
            aad,
          });
          assert.equal(
            decoder.decode(opener.openChunk(c0)) + decoder.decode(opener.openChunk(c1)),
            'frame-0|frame-1',
          );
          opener.finish();
          opener.close();
        } finally {
          bobCached.close();
          alicePrepared.close();
        }
      } finally {
        bob.zeroize();
        alice.zeroize();
      }
    }
  });

  it('supports multiSealPrepared in ROUTING_HINT and ANONYMOUS modes and enforces errors', () => {
    for (const { suite, policy, name } of [
      { suite: Suite.SOVEREIGN_MAX_FRODO, policy: Policy.SOVEREIGN_MAX, name: '0x0102' },
      { suite: Suite.SOVEREIGN_TURBO_MRAE, policy: Policy.SOVEREIGN_MAX, name: '0x0112' },
      { suite: Suite.INTEROP_XWING, policy: Policy.INTEROP_XWING, name: '0x0201' },
    ]) {
      const alice = ctai.kemKeygen({ suite, epoch: 4 });
      const bob = ctai.kemKeygen({ suite, epoch: 4 });
      const eve = ctai.kemKeygen({ suite, epoch: 4 });
      const sender = ctai.sigKeygen({ suite, epoch: 4 });
      const senderPrepared = ctai.prepareSigKey(sender);
      const bobExpanded = ctai.expandKemKey({
        seed: bob.seed,
        suite,
        epoch: 4,
        cacheMatrixA: true,
      });

      const payload = encoder.encode(`multi-prepared-${name}`);
      const aad = `multi-prepared-aad-${name}`;

      try {
        for (const mode of [RecipientMode.ROUTING_HINT, RecipientMode.ANONYMOUS]) {
          const env = ctai.multiSealPrepared({
            senderKey: senderPrepared,
            policy,
            minEpoch: 4,
            requireSenderSignature: true,
            recipientEks: [alice.ek, bob.ek],
            mode,
            plaintext: payload,
            aad,
          });

          const hdr = ctai.inspectHeader(env);
          assert.equal(hdr.suite, suite);
          assert.equal(hdr.envelopeType, EnvelopeType.MULTI_RECIP);
          assert.equal(hdr.flags, EnvelopeFlags.ATTACHED_SIG);
          assert.equal(hdr.keyEpoch, 4);

          assert.deepEqual(
            ctai.multiOpen({
              suite,
              policy,
              minEpoch: 4,
              requireSenderSignature: true,
              recipientSeed: alice.seed,
              recipientEpoch: 4,
              expectedSenderVk: sender.vk,
              envelope: env,
              aad,
            }),
            payload,
          );
          assert.deepEqual(
            ctai.multiOpenExpanded({
              recipientKey: bobExpanded,
              policy,
              minEpoch: 4,
              requireSenderSignature: true,
              expectedSenderVk: sender.vk,
              envelope: env,
              aad,
            }),
            payload,
          );
          assertCtaiStatus(
            () =>
              ctai.multiOpen({
                suite,
                policy,
                minEpoch: 4,
                requireSenderSignature: true,
                recipientSeed: eve.seed,
                recipientEpoch: 4,
                expectedSenderVk: sender.vk,
                envelope: env,
                aad,
              }),
            Status.AUTHENTICATION_FAILED,
            `${name} mode=${mode} outsider rejected`,
          );
        }
      } finally {
        senderPrepared.close();
        bobExpanded.close();
        alice.zeroize();
        bob.zeroize();
        eve.zeroize();
        sender.zeroize();
      }

      assertCtaiStatus(
        () =>
          ctai.multiSealPrepared({
            senderKey: senderPrepared,
            policy,
            minEpoch: 4,
            recipientEks: [alice.ek],
            plaintext: payload,
          }),
        Status.INVALID_ARGUMENT,
        `${name} closed PreparedSigKey rejected in multiSealPrepared`,
      );
    }

    // 0x0301 CNSA-2.0-Strict rejects multiSealPrepared with POLICY_VIOLATION
    const cnsaBob = ctai.kemKeygen({ suite: Suite.CNSA2_STRICT, epoch: 1 });
    const cnsaSender = ctai.sigKeygen({ suite: Suite.CNSA2_STRICT, epoch: 1 });
    const cnsaPrepared = ctai.prepareSigKey(cnsaSender);
    try {
      assertCtaiStatus(
        () =>
          ctai.multiSealPrepared({
            senderKey: cnsaPrepared,
            policy: Policy.CNSA2_STRICT_OPT_IN,
            minEpoch: 1,
            requireSenderSignature: true,
            recipientEks: [cnsaBob.ek],
            mode: RecipientMode.ROUTING_HINT,
            plaintext: 'forbidden',
          }),
        Status.POLICY_VIOLATION,
        'CNSA2_STRICT forbids multiSealPrepared',
      );
    } finally {
      cnsaPrepared.close();
      cnsaBob.zeroize();
      cnsaSender.zeroize();
    }
  });

  it('frees WASM output buffer and zeroizes JS seed on error paths in kemKeygen and sigKeygen', async () => {
    const wasmUrl = new URL('../../../target/wasm32-unknown-unknown/release/ctai_wasm.wasm', import.meta.url);
    const wasmBytes = await readFile(wasmUrl);

    /** @type {Array<[number, number]>} */
    let freeBufCalls = [];
    /** @type {[number, number] | null} */
    let lastAllocatedOut = null;

    const origInstantiate = WebAssembly.instantiate;
    WebAssembly.instantiate = async function spyInstantiate(src, importObj) {
      const result = await origInstantiate.call(this, src, importObj);
      const rawExports = result.instance.exports;
      const wrappedExports = {
        ...rawExports,
        ctai_wasm_kem_keygen: (suite, epoch, seedPtr, ptrSlot, lenSlot) => {
          const rc = rawExports.ctai_wasm_kem_keygen(suite, epoch, seedPtr, ptrSlot, lenSlot);
          if (rc === Status.OK) {
            const dv = new DataView(rawExports.memory.buffer);
            lastAllocatedOut = [dv.getUint32(ptrSlot, true), dv.getUint32(lenSlot, true)];
          }
          return rc;
        },
        ctai_wasm_sig_keygen: (suite, epoch, seedPtr, ptrSlot, lenSlot) => {
          const rc = rawExports.ctai_wasm_sig_keygen(suite, epoch, seedPtr, ptrSlot, lenSlot);
          if (rc === Status.OK) {
            const dv = new DataView(rawExports.memory.buffer);
            lastAllocatedOut = [dv.getUint32(ptrSlot, true), dv.getUint32(lenSlot, true)];
          }
          return rc;
        },
        ctai_wasm_free_buf: (ptr, len) => {
          freeBufCalls.push([ptr >>> 0, len >>> 0]);
          return rawExports.ctai_wasm_free_buf(ptr, len);
        },
      };
      return {
        module: result.module,
        instance: Object.create(WebAssembly.Instance.prototype, {
          exports: { value: wrappedExports, enumerable: true },
        }),
      };
    };

    let spyClient;
    try {
      spyClient = await initCtai(wasmBytes);
    } finally {
      WebAssembly.instantiate = origInstantiate;
    }

    const origSlice = Uint8Array.prototype.slice;

    for (const method of ['kemKeygen', 'sigKeygen']) {
      // Case 1: readSeed64 throws -> WASM EK/VK output buffer must still be freed via ctai_wasm_free_buf
      freeBufCalls = [];
      lastAllocatedOut = null;
      let sliceCalls = 0;
      Uint8Array.prototype.slice = function failFirstSlice(...args) {
        sliceCalls += 1;
        if (sliceCalls === 1) {
          throw new Error('simulated readSeed64 OOM');
        }
        return origSlice.apply(this, args);
      };
      try {
        assert.throws(
          () => spyClient[method]({ suite: Suite.INTEROP_XWING, epoch: 1 }),
          /simulated readSeed64 OOM/,
        );
      } finally {
        Uint8Array.prototype.slice = origSlice;
      }
      assert.ok(lastAllocatedOut !== null && lastAllocatedOut[0] !== 0 && lastAllocatedOut[1] > 0);
      assert.deepEqual(
        freeBufCalls,
        [lastAllocatedOut],
        `${method}: readSeed64 throw must free WASM output buffer once via ctai_wasm_free_buf`,
      );

      // Case 2: takeOutBuffer throws after readSeed64 -> seed must be zeroized AND WASM buffer freed
      freeBufCalls = [];
      lastAllocatedOut = null;
      sliceCalls = 0;
      /** @type {Uint8Array | null} */
      let capturedSeed = null;
      Uint8Array.prototype.slice = function failSecondSlice(...args) {
        sliceCalls += 1;
        if (sliceCalls === 1) {
          const out = origSlice.apply(this, args);
          capturedSeed = out;
          return out;
        }
        if (sliceCalls === 2) {
          throw new Error('simulated takeOutBuffer OOM');
        }
        return origSlice.apply(this, args);
      };
      try {
        assert.throws(
          () => spyClient[method]({ suite: Suite.INTEROP_XWING, epoch: 1 }),
          /simulated takeOutBuffer OOM/,
        );
      } finally {
        Uint8Array.prototype.slice = origSlice;
      }
      assert.ok(capturedSeed instanceof Uint8Array && capturedSeed.byteLength === SEED_BYTES);
      assert.ok(
        capturedSeed.every((b) => b === 0),
        `${method}: takeOutBuffer throw after readSeed64 must zeroize JS seed`,
      );
      assert.ok(lastAllocatedOut !== null && lastAllocatedOut[0] !== 0 && lastAllocatedOut[1] > 0);
      assert.deepEqual(
        freeBufCalls,
        [lastAllocatedOut],
        `${method}: takeOutBuffer throw must free WASM output buffer once via ctai_wasm_free_buf`,
      );
    }
  });

  it('handles wasm32 reentrant sig_key_free during host RNG and preserves *_into input bytes on overlap', async () => {
    const wasmUrl = new URL('../../../target/wasm32-unknown-unknown/release/ctai_wasm.wasm', import.meta.url);
    const wasmBytes = await readFile(wasmUrl);

    let rawMem = null;
    /** @type {(() => void) | null} */
    let onRandomHook = null;
    const { instance } = await WebAssembly.instantiate(wasmBytes, {
      env: {
        ctai_get_random(ptr, len) {
          const view = new Uint8Array(rawMem.buffer, ptr >>> 0, len >>> 0);
          globalThis.crypto.getRandomValues(view);
          if (onRandomHook !== null) {
            const hook = onRandomHook;
            onRandomHook = null;
            hook();
          }
          return Status.OK;
        },
      },
    });
    const exp = instance.exports;
    rawMem = exp.memory;

    // 1. Reentrant ctai_wasm_sig_key_free inside env.ctai_get_random during ctai_wasm_sign_prepared
    // Prepare a deterministic 64-byte signing seed (no host RNG call yet) so sign_prepared triggers
    // the first DRBG seed call while holding the cloned Arc<PreparedSigState>.
    const seedPtr = exp.ctai_wasm_alloc(64) >>> 0;
    const slots = exp.ctai_wasm_alloc(16) >>> 0;
    const msgBytes = encoder.encode('reentrant-sign-check');
    const msgPtr = exp.ctai_wasm_alloc(msgBytes.byteLength) >>> 0;
    new Uint8Array(rawMem.buffer, seedPtr, 64).fill(0x42);
    new Uint8Array(rawMem.buffer, msgPtr, msgBytes.byteLength).set(msgBytes);

    assert.equal(exp.ctai_wasm_sig_key_prepare(Suite.INTEROP_XWING, seedPtr, 1, slots), Status.OK);
    const sigHandle = new DataView(rawMem.buffer).getUint32(slots, true);
    assert.ok(sigHandle > 0);

    let hookRan = false;
    onRandomHook = () => {
      hookRan = true;
      exp.ctai_wasm_sig_key_free(sigHandle);
    };
    const rcSign = exp.ctai_wasm_sign_prepared(
      sigHandle,
      Policy.INTEROP_XWING,
      1,
      0,
      msgPtr,
      msgBytes.byteLength,
      0,
      0,
      0,
      slots + 4,
      slots + 8,
    );
    assert.equal(hookRan, true, 'env.ctai_get_random reentrant hook must have executed');
    assert.equal(rcSign, Status.OK, 'in-flight sign_prepared must succeed despite reentrant free');

    const dv = new DataView(rawMem.buffer);
    const envPtr = dv.getUint32(slots + 4, true);
    const envLen = dv.getUint32(slots + 8, true);
    assert.ok(envPtr > 0 && envLen > 0);
    exp.ctai_wasm_free_buf(envPtr, envLen);

    // Subsequent call with freed sigHandle must fail closed (proving reentrant free actually removed it)
    const rcStale = exp.ctai_wasm_sign_prepared(
      sigHandle,
      Policy.INTEROP_XWING,
      1,
      0,
      msgPtr,
      msgBytes.byteLength,
      0,
      0,
      0,
      slots + 4,
      slots + 8,
    );
    assert.equal(rcStale, Status.INVALID_ARGUMENT);

    // 2. Reentrant ctai_wasm_stream_sealer_free inside env.ctai_get_random during seal_chunk
    // exercises the wasm32 deferred-free queue without failing or leaking the handle.
    // Suite 0x0103 draws fresh 24 B nonces per chunk, refilling the 4 KiB DRBG buffer after ~170 chunks.
    const kemSeedPtr = exp.ctai_wasm_alloc(64) >>> 0;
    assert.equal(exp.ctai_wasm_kem_keygen(Suite.SOVEREIGN_BALANCED, 1, kemSeedPtr, slots, slots + 4), Status.OK);
    const ekPtr = new DataView(rawMem.buffer).getUint32(slots, true);
    const ekLen = new DataView(rawMem.buffer).getUint32(slots + 4, true);

    const sealerH = exp.ctai_wasm_stream_sealer_new(
      Suite.SOVEREIGN_BALANCED,
      Policy.SOVEREIGN_BALANCED_NON_MRAE,
      1,
      0,
      ekPtr,
      ekLen,
      0,
      0,
      slots + 8,
    ) >>> 0;
    assert.ok(sealerH > 0);

    let sealerHookRan = false;
    onRandomHook = () => {
      sealerHookRan = true;
      exp.ctai_wasm_stream_sealer_free(sealerH);
    };
    for (let i = 0; i < 200 && !sealerHookRan; i += 1) {
      const rcChunk = exp.ctai_wasm_stream_sealer_seal_chunk(
        sealerH,
        0,
        0,
        0,
        slots + 4,
        slots + 8,
      );
      assert.equal(rcChunk, Status.OK, 'in-flight seal_chunk must succeed despite reentrant deferred free');
      const cPtr = new DataView(rawMem.buffer).getUint32(slots + 4, true);
      const cLen = new DataView(rawMem.buffer).getUint32(slots + 8, true);
      assert.ok(cPtr > 0 && cLen > 0);
      exp.ctai_wasm_free_buf(cPtr, cLen);
    }
    assert.equal(sealerHookRan, true, 'non-MRAE stream sealer must trigger DRBG refill via env.ctai_get_random');

    // Deferred free must have drained so sealerH is now invalid
    const rcAfterDeferredFree = exp.ctai_wasm_stream_sealer_seal_chunk(
      sealerH,
      msgPtr,
      msgBytes.byteLength,
      1,
      slots + 4,
      slots + 8,
    );
    assert.equal(rcAfterDeferredFree, Status.STREAM_STATE_VIOLATION);
    exp.ctai_wasm_free_buf(ekPtr, ekLen);
    exp.ctai_wasm_dealloc_zeroize(kemSeedPtr, 64);

    // 3. Overlapping out_len_slot and input bytes on *_into must return INVALID_ARGUMENT without clobbering input
    const scratchPtr = exp.ctai_wasm_scratch_ptr() >>> 0;
    const inBuf = scratchPtr + 64;
    const outBuf = scratchPtr + 256;
    new Uint8Array(rawMem.buffer, inBuf, 32).fill(0xab);
    new Uint8Array(rawMem.buffer, outBuf, 256).fill(0xcd);

    const rcSealOv = exp.ctai_wasm_stream_sealer_seal_chunk_into(
      0,
      inBuf,
      32,
      0,
      outBuf,
      256,
      inBuf,
    );
    assert.equal(rcSealOv, Status.INVALID_ARGUMENT);
    assert.ok(
      new Uint8Array(rawMem.buffer, inBuf, 32).every((b) => b === 0xab),
      'seal_chunk_into overlap must not clobber input bytes',
    );

    const rcOpenOv = exp.ctai_wasm_stream_opener_open_chunk_into(
      0,
      inBuf,
      32,
      outBuf,
      256,
      inBuf,
    );
    assert.equal(rcOpenOv, Status.INVALID_ARGUMENT);
    assert.ok(
      new Uint8Array(rawMem.buffer, inBuf, 32).every((b) => b === 0xab),
      'open_chunk_into overlap must not clobber input bytes',
    );

    exp.ctai_wasm_scratch_zeroize();
    exp.ctai_wasm_dealloc_zeroize(msgPtr, msgBytes.byteLength);
    exp.ctai_wasm_dealloc_zeroize(slots, 16);
    exp.ctai_wasm_dealloc_zeroize(seedPtr, 64);
  });

  it('supports 0x05 SessionChannel across 0x0102, 0x0112, 0x0113, 0x0114, and 0x0201 with key-phase rotation, PQ PCS rekey, cancel, and tamper rejection', () => {
    const matrix = [
      { suiteId: Suite.SOVEREIGN_MAX_FRODO, policy: Policy.SOVEREIGN_MAX, name: '0x0102' },
      { suiteId: Suite.SOVEREIGN_TURBO_MRAE, policy: Policy.SOVEREIGN_MAX, name: '0x0112' },
      { suiteId: Suite.SOVEREIGN_TURBO_SW_MRAE, policy: Policy.SOVEREIGN_MAX, name: '0x0113' },
      { suiteId: Suite.SOVEREIGN_STREAM_AEGIS, policy: Policy.SOVEREIGN_STREAM_HFT, name: '0x0114' },
      { suiteId: Suite.INTEROP_XWING, policy: Policy.INTEROP_XWING, name: '0x0201' },
    ];

    for (const { suiteId, policy, name } of matrix) {
      const resp = ctai.kemKeygen({ suite: suiteId, epoch: 4 });
      const respExpanded = ctai.expandKemKey({
        suite: suiteId,
        epoch: 4,
        seed: resp.seed,
        cacheMatrixA: true,
      });
      const aad = `session-aad-${name}`;

      try {
        // requireSenderSignature: true fails closed with POLICY_VIOLATION
        assertCtaiStatus(
          () =>
            ctai.sessionInitiate({
              suiteId,
              policy,
              minEpoch: 4,
              requireSenderSignature: true,
              responderEk: resp.ek,
              aad,
            }),
          Status.POLICY_VIOLATION,
          `${name} sessionInitiate rejects requireSenderSignature`,
        );

        // Flight 1 & Flight 2 handshake
        const { pending, clientHello } = ctai.sessionInitiate({
          suiteId,
          policy,
          minEpoch: 4,
          responderEk: resp.ek,
          aad,
        });
        const chHdr = ctai.inspectHeader(clientHello);
        assert.equal(chHdr.suite, suiteId);
        assert.equal(chHdr.envelopeType, EnvelopeType.SESSION_CHANNEL);
        assert.equal(chHdr.flags, EnvelopeFlags.SESSION_HANDSHAKE);
        assert.equal(chHdr.keyEpoch, 4);

        // Wrong AAD on accept causes initiator finish MAC check to fail
        const wrongAccept = ctai.sessionAcceptExpanded({
          suiteId,
          policy,
          minEpoch: 4,
          responderKey: respExpanded,
          clientHello,
          aad: 'wrong-aad',
        });
        wrongAccept.channel.close();

        const { channel: responder, serverHello } = ctai.sessionAcceptExpanded({
          suiteId,
          policy,
          minEpoch: 4,
          responderKey: respExpanded,
          clientHello,
          aad,
        });
        const shHdr = ctai.inspectHeader(serverHello);
        assert.equal(shHdr.suite, suiteId);
        assert.equal(shHdr.envelopeType, EnvelopeType.SESSION_CHANNEL);
        assert.equal(shHdr.flags, EnvelopeFlags.SESSION_HANDSHAKE_ACK);

        // Malformed serverHello preserves pending for subsequent valid finish
        assertCtaiStatus(
          () => pending.finish(new Uint8Array(16)),
          Status.MALFORMED_HEADER,
          `${name} malformed serverHello rejected`,
        );

        const initiator = pending.finish(serverHello);
        // pending was consumed on finish; close() is a safe idempotent no-op
        pending.close();
        assertCtaiStatus(
          () => pending.finish(serverHello),
          Status.STREAM_STATE_VIOLATION,
          `${name} consumed pending cannot finish twice`,
        );

        try {
          const initInfo0 = initiator.info();
          assert.equal(initInfo0.suiteId, suiteId);
          assert.equal(initInfo0.pqRekeyEpoch, 0);
          assert.equal(initInfo0.txPhaseGeneration, 0);
          assert.equal(initInfo0.rxPhaseGeneration, 0);

          // Invalid key-phase limits fail without corrupting channel; 64 succeeds
          assertCtaiStatus(
            () => initiator.setKeyPhaseLimit(63),
            Status.MALFORMED_HEADER,
            `${name} key-phase limit < 64 rejected`,
          );
          initiator.setKeyPhaseLimit(64);
          responder.setKeyPhaseLimit(64);

          // Bidirectional frame roundtrip + frameWireLen + sealFrameInto / openFrameInto + BUFFER_TOO_SMALL
          const msg0 = encoder.encode(`c2s-frame-0-${name}`);
          const expectedWireLen = initiator.frameWireLen(msg0.byteLength);
          const tinyOut = new Uint8Array(8);
          assertCtaiStatus(
            () => initiator.sealFrameInto(msg0, tinyOut),
            Status.BUFFER_TOO_SMALL,
            `${name} sealFrameInto BUFFER_TOO_SMALL`,
          );

          const frameBuf = new Uint8Array(expectedWireLen);
          const sealedLen = initiator.sealFrameInto(msg0, frameBuf);
          assert.equal(sealedLen, expectedWireLen);

          assertCtaiStatus(
            () => responder.openFrameInto(frameBuf, new Uint8Array(4)),
            Status.BUFFER_TOO_SMALL,
            `${name} openFrameInto BUFFER_TOO_SMALL leaves replay window clean`,
          );

          // Tampered frame fails closed without mutating replay window
          const tampered = frameBuf.slice();
          tampered[tampered.byteLength - 1] ^= 0x80;
          assertCtaiStatus(
            () => responder.openFrame(tampered),
            Status.AUTHENTICATION_FAILED,
            `${name} tampered data frame rejected`,
          );

          const openBuf = new Uint8Array(msg0.byteLength);
          const openedLen = responder.openFrameInto(frameBuf, openBuf);
          assert.equal(openedLen, msg0.byteLength);
          assert.deepEqual(openBuf, msg0);

          // Replay rejected
          assertCtaiStatus(
            () => responder.openFrame(frameBuf),
            Status.STREAM_STATE_VIOLATION,
            `${name} replayed data frame rejected`,
          );

          // Reverse direction (responder -> initiator) with string input
          const s2cFrame = responder.sealFrame(`s2c-reply-${name}`);
          assert.equal(decoder.decode(initiator.openFrame(s2cFrame)), `s2c-reply-${name}`);

          // Large >64 KiB frame exercises fallback allocation path
          const largePt = new Uint8Array(70_000).fill(0x5a);
          const largeFrame = initiator.sealFrame(largePt);
          assert.deepEqual(responder.openFrame(largeFrame), largePt);

          // Symmetric Key Phase rotation after 64 frames (tx_seq already at 2, send 64 more -> gen 1)
          for (let i = 0; i < 64; i += 1) {
            const f = initiator.sealFrame(`phase-frame-${i}`);
            const p = responder.openFrame(f);
            assert.equal(decoder.decode(p), `phase-frame-${i}`);
          }
          assert.equal(initiator.info().txPhaseGeneration, 1, `${name} txPhaseGeneration rotated to 1`);
          assert.equal(responder.info().rxPhaseGeneration, 1, `${name} rxPhaseGeneration rotated to 1`);

          // Responder cannot initiate PQ PCS rekey
          assertCtaiStatus(
            () =>
              responder.initiatePqRekey({
                policy,
                minEpoch: 4,
                peerEk: resp.ek,
              }),
            Status.STREAM_STATE_VIOLATION,
            `${name} responder initiatePqRekey rejected`,
          );

          // Initiator initiates PQ PCS rekey -> cancelPendingPqRekey -> stale activate fails
          const cancelled = initiator.initiatePqRekey({
            policy,
            minEpoch: 4,
            peerEk: resp.ek,
          });
          const rkHdr = ctai.inspectHeader(cancelled.rekeyWire);
          assert.equal(rkHdr.envelopeType, EnvelopeType.SESSION_CHANNEL);
          assert.equal(rkHdr.flags, EnvelopeFlags.SESSION_REKEY);

          initiator.cancelPendingPqRekey();
          assertCtaiStatus(
            () => initiator.activatePqRekey(cancelled.pendingRekey),
            Status.STREAM_STATE_VIOLATION,
            `${name} cancelled pendingRekey activation rejected`,
          );
          cancelled.pendingRekey.close();

          // Fresh PQ PCS rekey -> tampered rekeyWire rejected -> valid apply + activate
          const { pendingRekey, rekeyWire } = initiator.initiatePqRekey({
            policy,
            minEpoch: 4,
            peerEk: resp.ek,
          });
          const badRekey = rekeyWire.slice();
          badRekey[badRekey.byteLength - 1] ^= 0x01;
          assertCtaiStatus(
            () =>
              responder.applyPqRekeyExpanded({
                policy,
                minEpoch: 4,
                ownKey: respExpanded,
                rekeyWire: badRekey,
              }),
            Status.AUTHENTICATION_FAILED,
            `${name} tampered rekeyWire rejected`,
          );

          responder.applyPqRekeyExpanded({
            policy,
            minEpoch: 4,
            ownKey: respExpanded,
            rekeyWire,
          });
          initiator.activatePqRekey(pendingRekey);
          pendingRekey.close(); // idempotent after consumption

          assert.equal(initiator.info().pqRekeyEpoch, 1, `${name} initiator pqRekeyEpoch == 1`);
          assert.equal(responder.info().pqRekeyEpoch, 1, `${name} responder pqRekeyEpoch == 1`);

          // Post-rekey bidirectional traffic succeeds under epoch 1
          const postC2s = initiator.sealFrame(`post-rekey-c2s-${name}`);
          assert.equal(decoder.decode(responder.openFrame(postC2s)), `post-rekey-c2s-${name}`);
          const postS2c = responder.sealFrame(`post-rekey-s2c-${name}`);
          assert.equal(decoder.decode(initiator.openFrame(postS2c)), `post-rekey-s2c-${name}`);
        } finally {
          initiator.close();
          initiator.close();
          responder.close();
        }

        // Closed channel rejects operations
        assertCtaiStatus(
          () => initiator.info(),
          Status.STREAM_STATE_VIOLATION,
          `${name} closed channel info rejected`,
        );

        // Tampered serverHello MAC fails with AUTHENTICATION_FAILED
        const t = ctai.sessionInitiate({
          suiteId,
          policy,
          minEpoch: 4,
          responderEk: resp.ek,
          aad,
        });
        try {
          const acc = ctai.sessionAcceptExpanded({
            suiteId,
            policy,
            minEpoch: 4,
            responderKey: respExpanded,
            clientHello: t.clientHello,
            aad,
          });
          acc.channel.close();
          const badSh = acc.serverHello.slice();
          badSh[badSh.byteLength - 1] ^= 0xff;
          assertCtaiStatus(
            () => t.pending.finish(badSh),
            Status.AUTHENTICATION_FAILED,
            `${name} tampered serverHello MAC rejected`,
          );
        } finally {
          t.pending.close();
        }
      } finally {
        respExpanded.close();
        resp.zeroize();
      }
    }
  });

  it('proves SessionChannel sealFrame/sealFrameInto/openFrame/openFrameInto make zero per-frame WASM heap allocs on scratch fast path and zeroize scratch', async () => {
    const wasmUrl = new URL('../../../target/wasm32-unknown-unknown/release/ctai_wasm.wasm', import.meta.url);
    const wasmBytes = await readFile(wasmUrl);

    let allocCount = 0;
    let deallocCount = 0;
    let scratchZeroizeCount = 0;
    let capturedExports = null;

    const origInstantiate = WebAssembly.instantiate;
    WebAssembly.instantiate = async function spyInstantiate(src, importObj) {
      const result = await origInstantiate.call(this, src, importObj);
      const rawExports = result.instance.exports;
      capturedExports = rawExports;
      const wrappedExports = {
        ...rawExports,
        ctai_wasm_alloc: (...args) => {
          allocCount += 1;
          return rawExports.ctai_wasm_alloc(...args);
        },
        ctai_wasm_dealloc_zeroize: (...args) => {
          deallocCount += 1;
          return rawExports.ctai_wasm_dealloc_zeroize(...args);
        },
        ctai_wasm_scratch_zeroize: (...args) => {
          scratchZeroizeCount += 1;
          return rawExports.ctai_wasm_scratch_zeroize(...args);
        },
      };
      return {
        module: result.module,
        instance: Object.create(WebAssembly.Instance.prototype, {
          exports: { value: wrappedExports, enumerable: true },
        }),
      };
    };

    let spyClient;
    try {
      spyClient = await initCtai(wasmBytes);
    } finally {
      WebAssembly.instantiate = origInstantiate;
    }

    const resp = spyClient.kemKeygen({ suite: Suite.INTEROP_XWING, epoch: 1 });
    const respKey = spyClient.expandKemKey(resp);
    const { pending, clientHello } = spyClient.sessionInitiate({
      suiteId: Suite.INTEROP_XWING,
      policy: Policy.INTEROP_XWING,
      minEpoch: 1,
      responderEk: resp.ek,
      aad: 'zero-alloc-session',
    });
    const { channel: responder, serverHello } = spyClient.sessionAcceptExpanded({
      suiteId: Suite.INTEROP_XWING,
      policy: Policy.INTEROP_XWING,
      minEpoch: 1,
      responderKey: respKey,
      clientHello,
      aad: 'zero-alloc-session',
    });
    const initiator = pending.finish(serverHello);

    const scratchPtr = capturedExports.ctai_wasm_scratch_ptr() >>> 0;
    const scratchLen = capturedExports.ctai_wasm_scratch_len() >>> 0;
    const assertScratchZeroed = (label) => {
      const view = new Uint8Array(capturedExports.memory.buffer, scratchPtr, scratchLen);
      assert.ok(view.every((b) => b === 0), `${label}: scratch buffer was not zeroized`);
    };

    try {
      const ptA = new Uint8Array(2048).fill(0x33);
      const ptB = new Uint8Array(1024).fill(0x77);
      const frameOut = new Uint8Array(initiator.frameWireLen(ptB.byteLength));
      const openOut = new Uint8Array(ptB.byteLength);

      // Reset counters before hot-path frame sealing/opening
      allocCount = 0;
      deallocCount = 0;
      scratchZeroizeCount = 0;

      const fA = initiator.sealFrame(ptA);
      const lenB = initiator.sealFrameInto(ptB, frameOut);
      assert.equal(lenB, frameOut.byteLength);

      assert.equal(allocCount, 0, 'SessionChannel seal fast path must make 0 ctai_wasm_alloc calls');
      assert.equal(deallocCount, 0, 'SessionChannel seal fast path must make 0 ctai_wasm_dealloc_zeroize calls');
      assert.equal(scratchZeroizeCount, 2, 'SessionChannel seal fast path must zeroize scratch on every call');
      assertScratchZeroed('after session seal');

      allocCount = 0;
      deallocCount = 0;
      scratchZeroizeCount = 0;

      assert.deepEqual(responder.openFrame(fA), ptA);

      // Tampered frame must still zeroize scratch in finally
      const badB = frameOut.slice();
      badB[badB.byteLength - 1] ^= 0xff;
      assertCtaiStatus(
        () => responder.openFrameInto(badB, openOut),
        Status.AUTHENTICATION_FAILED,
        'Tampered session frame fails closed',
      );
      assertScratchZeroed('after failed openFrameInto');

      const openedB = responder.openFrameInto(frameOut, openOut);
      assert.equal(openedB, ptB.byteLength);
      assert.deepEqual(openOut, ptB);

      assert.equal(allocCount, 0, 'SessionChannel open fast path must make 0 ctai_wasm_alloc calls');
      assert.equal(deallocCount, 0, 'SessionChannel open fast path must make 0 ctai_wasm_dealloc_zeroize calls');
      assert.equal(scratchZeroizeCount, 3, 'SessionChannel open fast path must zeroize scratch on success & failure');
      assertScratchZeroed('after session open');
    } finally {
      initiator.close();
      responder.close();
      respKey.close();
      resp.zeroize();
    }
  });

  it('supports 0x07 MerkleBatchSigned across 0x0102 and 0x0201 with 32-leaf batch, proof verification, and tamper rejection', () => {
    const matrix = [
      { suiteId: Suite.SOVEREIGN_MAX_FRODO, policy: Policy.SOVEREIGN_MAX, name: '0x0102' },
      { suiteId: Suite.INTEROP_XWING, policy: Policy.INTEROP_XWING, name: '0x0201' },
    ];

    for (const { suiteId, policy, name } of matrix) {
      const signer = ctai.sigKeygen({ suite: suiteId, epoch: 5 });
      const other = ctai.sigKeygen({ suite: suiteId, epoch: 5 });
      const prepared = ctai.prepareSigKey(signer);
      const aad = `merkle-aad-${name}`;

      // 32 leaves including empty 0-byte payload, UTF-8 strings, and binary Uint8Array leaves
      const messages = Array.from({ length: 32 }, (_, i) => {
        if (i === 0) return new Uint8Array(0);
        if (i % 2 === 1) return `leaf-${name}-index-${i}`;
        return new Uint8Array(64).fill((i * 7 + 3) & 0xff);
      });

      try {
        // Empty messages array rejected early
        assertCtaiStatus(
          () =>
            ctai.merkleSignBatchPrepared({
              suiteId,
              policy,
              minEpoch: 5,
              signerKey: prepared,
              messages: [],
              aad,
            }),
          Status.MALFORMED_HEADER,
          `${name} empty merkle batch rejected`,
        );

        const batch = ctai.merkleSignBatchPrepared({
          suiteId,
          policy,
          minEpoch: 5,
          signerKey: prepared,
          messages,
          aad,
        });

        try {
          assert.equal(batch.leafCount(), 32);
          const headerWire = batch.headerWire();
          const hdr = ctai.inspectHeader(headerWire);
          assert.equal(hdr.suite, suiteId);
          assert.equal(hdr.envelopeType, EnvelopeType.MERKLE_BATCH_SIGNED);
          assert.equal(hdr.flags, EnvelopeFlags.NONE);
          assert.equal(hdr.keyEpoch, 5);

          // Out-of-bounds leaf proof extraction rejected
          assertCtaiStatus(
            () => batch.extractProof(32),
            Status.MALFORMED_HEADER,
            `${name} out-of-bounds extractProof rejected`,
          );

          // Wrong AAD / wrong VK / tampered header rejected on merkleVerifyHeader
          assertCtaiStatus(
            () =>
              ctai.merkleVerifyHeader({
                suiteId,
                policy,
                minEpoch: 5,
                senderVk: signer.vk,
                headerWire,
                aad: 'tampered-aad',
              }),
            Status.AUTHENTICATION_FAILED,
            `${name} merkleVerifyHeader tampered AAD rejected`,
          );
          assertCtaiStatus(
            () =>
              ctai.merkleVerifyHeader({
                suiteId,
                policy,
                minEpoch: 5,
                senderVk: other.vk,
                headerWire,
                aad,
              }),
            Status.AUTHENTICATION_FAILED,
            `${name} merkleVerifyHeader wrong VK rejected`,
          );
          const badHeader = headerWire.slice();
          badHeader[badHeader.byteLength - 1] ^= 0x01;
          assertCtaiStatus(
            () =>
              ctai.merkleVerifyHeader({
                suiteId,
                policy,
                minEpoch: 5,
                senderVk: signer.vk,
                headerWire: badHeader,
                aad,
              }),
            Status.AUTHENTICATION_FAILED,
            `${name} tampered merkle header rejected`,
          );

          // Authenticate header once and verify all 32 item proofs
          const root = ctai.merkleVerifyHeader({
            suiteId,
            policy,
            minEpoch: 5,
            senderVk: signer.vk,
            headerWire,
            aad,
          });
          try {
            const proofs = [];
            for (let i = 0; i < messages.length; i += 1) {
              const proof = batch.extractProof(i);
              proofs.push(proof);
              root.verifyItemProof(messages[i], proof);
            }

            // Tampered message rejected
            assertCtaiStatus(
              () => root.verifyItemProof('tampered-leaf-content', proofs[1]),
              Status.AUTHENTICATION_FAILED,
              `${name} tampered leaf message rejected`,
            );

            // Swapped proof for wrong leaf rejected
            assertCtaiStatus(
              () => root.verifyItemProof(messages[2], proofs[3]),
              Status.AUTHENTICATION_FAILED,
              `${name} swapped leaf proof rejected`,
            );

            // Tampered proof byte rejected
            const badProof = proofs[5].slice();
            badProof[badProof.byteLength - 1] ^= 0x40;
            assertCtaiStatus(
              () => root.verifyItemProof(messages[5], badProof),
              Status.AUTHENTICATION_FAILED,
              `${name} tampered proof bytes rejected`,
            );
          } finally {
            root.close();
            root.close();
          }

          // Closed root rejects verification
          assertCtaiStatus(
            () => root.verifyItemProof(messages[0], batch.extractProof(0)),
            Status.INVALID_ARGUMENT,
            `${name} closed VerifiedMerkleRoot rejected`,
          );
        } finally {
          batch.close();
          batch.close();
        }

        // Closed batch rejects operations
        assertCtaiStatus(
          () => batch.leafCount(),
          Status.INVALID_ARGUMENT,
          `${name} closed MerkleBatch rejected`,
        );
      } finally {
        prepared.close();
        signer.zeroize();
        other.zeroize();
      }
    }
  });

  it('enforces PRODUCTION_V1_SOVEREIGN (6), PRODUCTION_V1_COMPACT (7), and PRODUCTION_V1_ANY (8) allowlists across 0x01-0x04 and rejects 0x05/0x07', () => {
    assert.equal(Policy.PRODUCTION_V1_SOVEREIGN, 6);
    assert.equal(Policy.PRODUCTION_V1_COMPACT, 7);
    assert.equal(Policy.PRODUCTION_V1_ANY, 8);

    const suiteSpecs = [
      { suite: Suite.SOVEREIGN_MAX_HQC, generalPolicy: Policy.SOVEREIGN_MAX_NON_LATTICE, name: '0x0101' },
      { suite: Suite.SOVEREIGN_MAX_FRODO, generalPolicy: Policy.SOVEREIGN_MAX, name: '0x0102' },
      { suite: Suite.SOVEREIGN_BALANCED, generalPolicy: Policy.SOVEREIGN_BALANCED_NON_MRAE, name: '0x0103' },
      { suite: Suite.SOVEREIGN_TURBO_MRAE, generalPolicy: Policy.SOVEREIGN_MAX, name: '0x0112' },
      { suite: Suite.SOVEREIGN_TURBO_SW_MRAE, generalPolicy: Policy.SOVEREIGN_MAX, name: '0x0113' },
      { suite: Suite.SOVEREIGN_STREAM_AEGIS, generalPolicy: Policy.SOVEREIGN_STREAM_HFT, name: '0x0114' },
      { suite: Suite.INTEROP_XWING, generalPolicy: Policy.INTEROP_XWING, name: '0x0201' },
      { suite: Suite.CNSA2_STRICT, generalPolicy: Policy.CNSA2_STRICT_OPT_IN, name: '0x0301' },
    ];

    const pt = encoder.encode('prod-v1-js-allowlist-payload');
    const aad = 'prod-v1-js-allowlist-aad';

    const fixtures = suiteSpecs.map(({ suite, generalPolicy, name }) => {
      const kem = ctai.kemKeygen({ suite, epoch: 2 });
      const sig = ctai.sigKeygen({ suite, epoch: 2 });
      const sealedEnv = ctai.seal({
        suite,
        policy: generalPolicy,
        minEpoch: 2,
        recipientEk: kem.ek,
        plaintext: pt,
        aad,
      });
      const signedEnv = ctai.sign({
        suite,
        policy: generalPolicy,
        minEpoch: 2,
        senderSeed: sig.seed,
        senderEpoch: 2,
        message: pt,
        aad,
      });
      return { suite, generalPolicy, name, kem, sig, sealedEnv, signedEnv };
    });

    try {
      const verifyAcceptsCoreOps = (policy, policyLabel, fx) => {
        const { suite, kem, sig, name } = fx;
        const expanded = ctai.expandKemKey({ seed: kem.seed, suite, epoch: 2 });
        const prepared = ctai.prepareSigKey({ seed: sig.seed, suite, epoch: 2 });
        try {
          // 0x01 SingleRecip (direct + prepared/expanded)
          const env = ctai.seal({
            suite,
            policy,
            minEpoch: 2,
            requireSenderSignature: true,
            recipientEk: kem.ek,
            senderSeed: sig.seed,
            senderEpoch: 2,
            plaintext: pt,
            aad,
          });
          assert.deepEqual(
            ctai.open({
              suite,
              policy,
              minEpoch: 2,
              requireSenderSignature: true,
              recipientSeed: kem.seed,
              recipientEpoch: 2,
              expectedSenderVk: sig.vk,
              envelope: env,
              aad,
            }),
            pt,
          );
          const envPrep = ctai.sealPrepared({
            senderKey: prepared,
            policy,
            minEpoch: 2,
            requireSenderSignature: true,
            recipientEk: kem.ek,
            plaintext: pt,
            aad,
          });
          assert.deepEqual(
            ctai.openExpanded({
              recipientKey: expanded,
              policy,
              minEpoch: 2,
              requireSenderSignature: true,
              expectedSenderVk: sig.vk,
              envelope: envPrep,
              aad,
            }),
            pt,
          );

          // 0x02 MultiRecip (direct + prepared/expanded)
          const mEnv = ctai.multiSeal({
            suite,
            policy,
            minEpoch: 2,
            requireSenderSignature: true,
            recipientEks: [kem.ek],
            mode: RecipientMode.ROUTING_HINT,
            senderSeed: sig.seed,
            senderEpoch: 2,
            plaintext: pt,
            aad,
          });
          assert.deepEqual(
            ctai.multiOpen({
              suite,
              policy,
              minEpoch: 2,
              requireSenderSignature: true,
              recipientSeed: kem.seed,
              recipientEpoch: 2,
              expectedSenderVk: sig.vk,
              envelope: mEnv,
              aad,
            }),
            pt,
          );
          const mPrep = ctai.multiSealPrepared({
            senderKey: prepared,
            policy,
            minEpoch: 2,
            requireSenderSignature: true,
            recipientEks: [kem.ek],
            mode: RecipientMode.ANONYMOUS,
            plaintext: pt,
            aad,
          });
          assert.deepEqual(
            ctai.multiOpenExpanded({
              recipientKey: expanded,
              policy,
              minEpoch: 2,
              requireSenderSignature: true,
              expectedSenderVk: sig.vk,
              envelope: mPrep,
              aad,
            }),
            pt,
          );

          // 0x03 Signed (direct + prepared)
          const sEnv = ctai.sign({
            suite,
            policy,
            minEpoch: 2,
            senderSeed: sig.seed,
            senderEpoch: 2,
            message: pt,
            aad,
          });
          assert.deepEqual(
            ctai.verify({ suite, policy, minEpoch: 2, senderVk: sig.vk, envelope: sEnv, aad }),
            pt,
          );
          const sPrep = ctai.signPrepared({
            senderKey: prepared,
            policy,
            minEpoch: 2,
            message: pt,
            aad,
          });
          assert.deepEqual(
            ctai.verify({ suite, policy, minEpoch: 2, senderVk: sig.vk, envelope: sPrep, aad }),
            pt,
          );

          // 0x04 StreamChunk (direct + expanded opener)
          const sealer = ctai.createStreamSealer({
            suite,
            policy,
            minEpoch: 2,
            recipientEk: kem.ek,
            aad,
          });
          const chunk = sealer.sealChunk(pt, true);
          sealer.close();

          const opener = ctai.createStreamOpener({
            suite,
            policy,
            minEpoch: 2,
            recipientSeed: kem.seed,
            recipientEpoch: 2,
            aad,
          });
          assert.deepEqual(opener.openChunk(chunk), pt);
          opener.finish();
          opener.close();

          const expOpener = ctai.streamOpenerNewExpanded({
            recipientKey: expanded,
            policy,
            minEpoch: 2,
            aad,
          });
          assert.deepEqual(expOpener.openChunk(chunk), pt);
          expOpener.finish();
          expOpener.close();
        } finally {
          expanded.close();
          prepared.close();
        }
        assert.ok(policyLabel.length > 0 && name.length > 0);
      };

      const verifyRejectsSuite = (policy, policyLabel, fx) => {
        const { suite, kem, sig, sealedEnv, signedEnv, name } = fx;
        assertCtaiStatus(
          () =>
            ctai.seal({
              suite,
              policy,
              minEpoch: 2,
              recipientEk: kem.ek,
              plaintext: pt,
              aad,
            }),
          Status.POLICY_VIOLATION,
          `${policyLabel} rejects seal on ${name}`,
        );
        assertCtaiStatus(
          () =>
            ctai.open({
              suite,
              policy,
              minEpoch: 2,
              recipientSeed: kem.seed,
              recipientEpoch: 2,
              envelope: sealedEnv,
              aad,
            }),
          Status.POLICY_VIOLATION,
          `${policyLabel} rejects open on ${name}`,
        );
        assertCtaiStatus(
          () =>
            ctai.multiSeal({
              suite,
              policy,
              minEpoch: 2,
              recipientEks: [kem.ek],
              plaintext: pt,
              aad,
            }),
          Status.POLICY_VIOLATION,
          `${policyLabel} rejects multiSeal on ${name}`,
        );
        assertCtaiStatus(
          () =>
            ctai.sign({
              suite,
              policy,
              minEpoch: 2,
              senderSeed: sig.seed,
              senderEpoch: 2,
              message: pt,
              aad,
            }),
          Status.POLICY_VIOLATION,
          `${policyLabel} rejects sign on ${name}`,
        );
        assertCtaiStatus(
          () =>
            ctai.verify({
              suite,
              policy,
              minEpoch: 2,
              senderVk: sig.vk,
              envelope: signedEnv,
              aad,
            }),
          Status.POLICY_VIOLATION,
          `${policyLabel} rejects verify on ${name}`,
        );
        assertCtaiStatus(
          () =>
            ctai.createStreamSealer({
              suite,
              policy,
              minEpoch: 2,
              recipientEk: kem.ek,
              aad,
            }),
          Status.POLICY_VIOLATION,
          `${policyLabel} rejects stream sealer on ${name}`,
        );
      };

      const verifyRejectsV03Ops = (policy, policyLabel, fx) => {
        const { suite, generalPolicy, kem, sig, name } = fx;
        const expanded = ctai.expandKemKey({ seed: kem.seed, suite, epoch: 2 });
        const prepared = ctai.prepareSigKey({ seed: sig.seed, suite, epoch: 2 });
        try {
          // 0x05 SessionChannel: initiate, acceptExpanded, initiatePqRekey, applyPqRekeyExpanded
          assertCtaiStatus(
            () =>
              ctai.sessionInitiate({
                suiteId: suite,
                policy,
                minEpoch: 2,
                responderEk: kem.ek,
                aad,
              }),
            Status.POLICY_VIOLATION,
            `${policyLabel} rejects 0x05 sessionInitiate on ${name}`,
          );

          const { pending, clientHello } = ctai.sessionInitiate({
            suiteId: suite,
            policy: generalPolicy,
            minEpoch: 2,
            responderEk: kem.ek,
            aad,
          });
          try {
            assertCtaiStatus(
              () =>
                ctai.sessionAcceptExpanded({
                  suiteId: suite,
                  policy,
                  minEpoch: 2,
                  responderKey: expanded,
                  clientHello,
                  aad,
                }),
              Status.POLICY_VIOLATION,
              `${policyLabel} rejects 0x05 sessionAcceptExpanded on ${name}`,
            );

            const { channel: respCh, serverHello } = ctai.sessionAcceptExpanded({
              suiteId: suite,
              policy: generalPolicy,
              minEpoch: 2,
              responderKey: expanded,
              clientHello,
              aad,
            });
            const initCh = pending.finish(serverHello);
            try {
              assertCtaiStatus(
                () =>
                  initCh.initiatePqRekey({
                    policy,
                    minEpoch: 2,
                    peerEk: kem.ek,
                  }),
                Status.POLICY_VIOLATION,
                `${policyLabel} rejects 0x05 initiatePqRekey on ${name}`,
              );

              const { pendingRekey, rekeyWire } = initCh.initiatePqRekey({
                policy: generalPolicy,
                minEpoch: 2,
                peerEk: kem.ek,
              });
              try {
                assertCtaiStatus(
                  () =>
                    respCh.applyPqRekeyExpanded({
                      policy,
                      minEpoch: 2,
                      ownKey: expanded,
                      rekeyWire,
                    }),
                  Status.POLICY_VIOLATION,
                  `${policyLabel} rejects 0x05 applyPqRekeyExpanded on ${name}`,
                );
              } finally {
                pendingRekey.close();
              }
            } finally {
              initCh.close();
              respCh.close();
            }
          } finally {
            pending.close();
          }

          // 0x07 MerkleBatchSigned: merkleSignBatchPrepared & merkleVerifyHeader
          assertCtaiStatus(
            () =>
              ctai.merkleSignBatchPrepared({
                suiteId: suite,
                policy,
                minEpoch: 2,
                signerKey: prepared,
                messages: ['leaf-0'],
                aad,
              }),
            Status.POLICY_VIOLATION,
            `${policyLabel} rejects 0x07 merkleSignBatchPrepared on ${name}`,
          );

          const batch = ctai.merkleSignBatchPrepared({
            suiteId: suite,
            policy: generalPolicy,
            minEpoch: 2,
            signerKey: prepared,
            messages: ['leaf-0'],
            aad,
          });
          try {
            const headerWire = batch.headerWire();
            assertCtaiStatus(
              () =>
                ctai.merkleVerifyHeader({
                  suiteId: suite,
                  policy,
                  minEpoch: 2,
                  senderVk: sig.vk,
                  headerWire,
                  aad,
                }),
              Status.POLICY_VIOLATION,
              `${policyLabel} rejects 0x07 merkleVerifyHeader on ${name}`,
            );
          } finally {
            batch.close();
          }
        } finally {
          expanded.close();
          prepared.close();
        }
      };

      const presetMatrix = [
        {
          policy: Policy.PRODUCTION_V1_SOVEREIGN,
          label: 'PRODUCTION_V1_SOVEREIGN',
          allowed: new Set([Suite.SOVEREIGN_MAX_FRODO]),
        },
        {
          policy: Policy.PRODUCTION_V1_COMPACT,
          label: 'PRODUCTION_V1_COMPACT',
          allowed: new Set([Suite.INTEROP_XWING]),
        },
        {
          policy: Policy.PRODUCTION_V1_ANY,
          label: 'PRODUCTION_V1_ANY',
          allowed: new Set([Suite.SOVEREIGN_MAX_FRODO, Suite.INTEROP_XWING]),
        },
      ];

      for (const { policy, label, allowed } of presetMatrix) {
        for (const fx of fixtures) {
          if (allowed.has(fx.suite)) {
            verifyAcceptsCoreOps(policy, label, fx);
            verifyRejectsV03Ops(policy, label, fx);
          } else {
            verifyRejectsSuite(policy, label, fx);
          }
        }
      }
    } finally {
      for (const fx of fixtures) {
        fx.kem.zeroize();
        fx.sig.zeroize();
      }
    }
  });

  it('exports all M2 WASM ABI symbols in compiled ctai_wasm.wasm', async () => {
    const wasmUrl = new URL(
      '../../../target/wasm32-unknown-unknown/release/ctai_wasm.wasm',
      import.meta.url,
    );
    const bytes = await readFile(wasmUrl);
    const mod = await WebAssembly.compile(bytes);
    const names = new Set(WebAssembly.Module.exports(mod).map((e) => e.name));
    const expected = [
      'ctai_wasm_context_encode_canonical',
      'ctai_wasm_seal_authenticated_object_prepared',
      'ctai_wasm_open_authenticated_object_expanded',
      'ctai_wasm_open_authenticated_object_expanded_with_receipt',
      'ctai_wasm_verify_ste_receipt',
      'ctai_wasm_atomic_stream_opener_new_expanded',
      'ctai_wasm_atomic_stream_push_chunk',
      'ctai_wasm_atomic_stream_finish_and_commit',
      'ctai_wasm_atomic_stream_opener_free',
      'ctai_wasm_verify_fault_hardened',
    ];
    for (const sym of expected) {
      assert.ok(names.has(sym), `Missing WASM export: ${sym}`);
    }
  });

  it('encodes canonical CTAI-CTX-v1 contexts and rejects schema, duplicate, and expiry violations', () => {
    assert.equal(CTAI_CTX_SCHEMA_CUSTOM, 0);
    assert.equal(CTAI_CTX_SCHEMA_STANDARD_OBJECT_V1, 1);
    assert.equal(CTAI_CTX_SCHEMA_STANDARD_RPC_V1, 2);
    assert.equal(CTAI_DEFAULT_ATOMIC_STREAM_MAX_BYTES, 64 * 1024 * 1024);
    assert.equal(EnvelopeType.SEEKABLE_ARCHIVE, 0x08);
    assert.deepEqual(STANDARD_OBJECT_V1_KEYS, [
      'tenant',
      'application',
      'purpose',
      'record_type',
      'object_id',
      'policy_version',
    ]);
    assert.deepEqual(STANDARD_RPC_V1_KEYS, [
      'tenant',
      'application',
      'purpose',
      'record_type',
      'object_id',
      'policy_version',
      'message_id',
      'expires_at_unix',
    ]);

    // Order-independent encoding via plain object, Map, options object, and ExpectedContext
    const ctxObj = ExpectedContext.standardObjectV1({
      tenant: 'acme-corp',
      application: 'ledger',
      purpose: 'archive',
      record_type: 'invoice',
      object_id: 'inv-42',
      policy_version: '2026.1',
      region: encoder.encode('eu-central-1'),
    });
    const ctxMap = ExpectedContext.standardObjectV1(
      new Map([
        ['region', 'eu-central-1'],
        ['policy_version', '2026.1'],
        ['object_id', 'inv-42'],
        ['record_type', 'invoice'],
        ['purpose', 'archive'],
        ['application', 'ledger'],
        ['tenant', 'acme-corp'],
      ]),
    );
    const aad1 = ctxObj.toCanonicalAad(ctai);
    const aad2 = ctai.encodeCanonicalContext(ctxMap);
    const aad3 = ctai.encodeCanonicalContext(
      {
        tenant: 'acme-corp',
        application: 'ledger',
        purpose: 'archive',
        record_type: 'invoice',
        object_id: 'inv-42',
        policy_version: '2026.1',
        region: 'eu-central-1',
      },
      { schemaKind: CTAI_CTX_SCHEMA_STANDARD_OBJECT_V1, schemaVersion: 1 },
    );
    const aad4 = ctai.encodeCanonicalContext({
      schemaKind: CTAI_CTX_SCHEMA_STANDARD_OBJECT_V1,
      schemaVersion: 1,
      entries: {
        region: 'eu-central-1',
        tenant: 'acme-corp',
        application: 'ledger',
        purpose: 'archive',
        record_type: 'invoice',
        object_id: 'inv-42',
        policy_version: '2026.1',
      },
    });
    assert.deepEqual(aad1, aad2);
    assert.deepEqual(aad1, aad3);
    assert.deepEqual(aad1, aad4);
    assert.equal(decoder.decode(aad1.subarray(0, 11)), 'CTAI-CTX-v1');
    assert.equal(aad1[11], 0);

    // STANDARD_RPC_V1 with integer (8-byte BE i64) and ASCII decimal timestamps
    const rpcInt = ExpectedContext.standardRpcV1({
      tenant: 'acme-rpc',
      application: 'settlement',
      purpose: 'command',
      record_type: 'rpc',
      object_id: 'req-1',
      policy_version: '1',
      message_id: 'msg-1',
      not_before_unix: 1700000000,
      expires_at_unix: 1700000600,
    });
    const rpcIntAad = rpcInt.toCanonicalAad(ctai);
    assert.ok(rpcIntAad.byteLength > 16);

    const rpcAscii = ExpectedContext.standardRpcV1({
      tenant: 'acme-rpc',
      application: 'settlement',
      purpose: 'command',
      record_type: 'rpc',
      object_id: 'req-2',
      policy_version: '1',
      message_id: 'msg-2',
      not_before_unix: '1700000000',
      expires_at_unix: '1700000600',
    });
    assert.ok(rpcAscii.toCanonicalAad(ctai).byteLength > 16);

    // Inverted RPC time bounds rejected (both integer and ASCII)
    assertCtaiStatus(
      () =>
        ExpectedContext.standardRpcV1({
          tenant: 'acme-rpc',
          application: 'settlement',
          purpose: 'command',
          record_type: 'rpc',
          object_id: 'req-3',
          policy_version: '1',
          message_id: 'msg-3',
          not_before_unix: 1700000900,
          expires_at_unix: 1700000100,
        }).toCanonicalAad(ctai),
      Status.POLICY_VIOLATION,
      'STANDARD_RPC_V1 rejects not_before > expires_at (int64)',
    );
    assertCtaiStatus(
      () =>
        ExpectedContext.standardRpcV1({
          tenant: 'acme-rpc',
          application: 'settlement',
          purpose: 'command',
          record_type: 'rpc',
          object_id: 'req-4',
          policy_version: '1',
          message_id: 'msg-4',
          not_before_unix: '1700000900',
          expires_at_unix: '1700000100',
        }).toCanonicalAad(ctai),
      Status.POLICY_VIOLATION,
      'STANDARD_RPC_V1 rejects not_before > expires_at (ASCII)',
    );

    // Missing required key rejected
    assertCtaiStatus(
      () =>
        ctai.encodeCanonicalContext(
          { tenant: 'acme', application: 'ledger' },
          { schemaKind: CTAI_CTX_SCHEMA_STANDARD_OBJECT_V1, schemaVersion: 1 },
        ),
      Status.POLICY_VIOLATION,
      'STANDARD_OBJECT_V1 rejects missing required keys',
    );

    // Duplicate key rejected
    assertCtaiStatus(
      () =>
        ctai.encodeCanonicalContext(
          [
            ['k', 'v1'],
            ['k', 'v2'],
          ],
          { schemaKind: CTAI_CTX_SCHEMA_CUSTOM, schemaVersion: 1 },
        ),
      Status.POLICY_VIOLATION,
      'CUSTOM rejects duplicate keys',
    );

    // Empty value, empty entry list, and schemaVersion 0 rejected
    assertCtaiStatus(
      () =>
        ctai.encodeCanonicalContext(
          { k: '' },
          { schemaKind: CTAI_CTX_SCHEMA_CUSTOM, schemaVersion: 1 },
        ),
      Status.POLICY_VIOLATION,
      'CUSTOM rejects empty value',
    );
    assertCtaiStatus(
      () =>
        ctai.encodeCanonicalContext({}, { schemaKind: CTAI_CTX_SCHEMA_CUSTOM, schemaVersion: 1 }),
      Status.POLICY_VIOLATION,
      'CUSTOM rejects empty entries',
    );
    assertCtaiStatus(
      () =>
        ctai.encodeCanonicalContext(
          { k: 'v' },
          { schemaKind: CTAI_CTX_SCHEMA_CUSTOM, schemaVersion: 0 },
        ),
      Status.POLICY_VIOLATION,
      'CUSTOM rejects schemaVersion 0',
    );

    // CUSTOM schemaVersion >= 1 succeeds
    const customAad = ExpectedContext.custom({ domain: 'audit', seq: '7' }, 3).toCanonicalAad(ctai);
    assert.ok(customAad.byteLength > 16);
  });

  it('enforces M2 authenticated objects, third-party StE receipts, and negative guards across 0x0102 and 0x0201', () => {
    const matrix = [
      { suite: Suite.SOVEREIGN_MAX_FRODO, policy: Policy.PRODUCTION_V1_SOVEREIGN, name: '0x0102' },
      { suite: Suite.INTEROP_XWING, policy: Policy.PRODUCTION_V1_COMPACT, name: '0x0201' },
    ];

    for (const { suite, policy, name } of matrix) {
      const recip = ctai.kemKeygen({ suite, epoch: 2 });
      const otherRecip = ctai.kemKeygen({ suite, epoch: 2 });
      const sender = ctai.sigKeygen({ suite, epoch: 2 });
      const otherSender = ctai.sigKeygen({ suite, epoch: 2 });
      const recipExpanded = ctai.expandKemKey({ seed: recip.seed, suite, epoch: 2 });
      const senderPrepared = ctai.prepareSigKey({ seed: sender.seed, suite, epoch: 2 });

      try {
        const ctxAlpha = ExpectedContext.standardObjectV1({
          tenant: 'tenant-alpha',
          application: 'billing',
          purpose: 'invoice',
          record_type: 'pdf',
          object_id: `obj-${name}`,
          policy_version: '2026.1',
        });
        const ctxAlphaAad = ctxAlpha.toCanonicalAad(ctai);
        const ctxBeta = ExpectedContext.standardObjectV1({
          tenant: 'tenant-beta',
          application: 'billing',
          purpose: 'invoice',
          record_type: 'pdf',
          object_id: `obj-${name}`,
          policy_version: '2026.1',
        });
        const rawNonCanonical = encoder.encode('raw-non-canonical-aad');
        const pt = encoder.encode(`m2-authenticated-payload-${name}`);

        // Positional API with ExpectedContext
        const env = ctai.sealAuthenticatedObjectPrepared(
          suite,
          recip.ek,
          senderPrepared,
          pt,
          ctxAlpha,
          { policy, minEpoch: 2 },
        );

        // Open with pre-encoded Uint8Array canonical AAD (positional)
        const opened = ctai.openAuthenticatedObjectExpanded(
          suite,
          recipExpanded,
          sender.vk,
          env,
          ctxAlphaAad,
          { policy, minEpoch: 2 },
        );
        assert.deepEqual(opened, pt);

        // Options-object API with receipt extraction
        const { plaintext, receipt } = ctai.openAuthenticatedObjectExpandedWithReceipt({
          suite,
          policy,
          minEpoch: 2,
          recipientKey: recipExpanded,
          expectedSenderVk: sender.vk,
          envelope: env,
          expectedContext: ctxAlpha,
        });
        assert.deepEqual(plaintext, pt);
        assert.ok(receipt.byteLength > 0);

        // Third-party receipt verification with ZERO recipient private key (bound to expectedRecipientEk)
        ctai.verifySteReceipt(suite, sender.vk, recip.ek, plaintext, ctxAlpha, receipt, {
          policy,
          minEpoch: 2,
        });
        ctai.verifySteReceipt({
          suite,
          policy,
          minEpoch: 2,
          senderVk: sender.vk,
          expectedRecipientEk: recip.ek,
          plaintext,
          expectedContext: ctxAlphaAad,
          receipt,
        });

        // Wrong expectedRecipientEk rejected with AUTHENTICATION_FAILED (positional & options)
        assertCtaiStatus(
          () =>
            ctai.verifySteReceipt(suite, sender.vk, otherRecip.ek, plaintext, ctxAlpha, receipt, {
              policy,
              minEpoch: 2,
            }),
          Status.AUTHENTICATION_FAILED,
          `${name} verifySteReceipt positional rejects wrong recipient EK`,
        );
        assertCtaiStatus(
          () =>
            ctai.verifySteReceipt({
              suite,
              policy,
              minEpoch: 2,
              senderVk: sender.vk,
              expectedRecipientEk: otherRecip.ek,
              plaintext,
              expectedContext: ctxAlpha,
              receipt,
            }),
          Status.AUTHENTICATION_FAILED,
          `${name} verifySteReceipt options rejects wrong recipient EK`,
        );

        // Raw non-canonical AAD rejected on seal, open, openWithReceipt, and verifySteReceipt
        assertCtaiStatus(
          () =>
            ctai.sealAuthenticatedObjectPrepared(
              suite,
              recip.ek,
              senderPrepared,
              pt,
              rawNonCanonical,
              { policy, minEpoch: 2 },
            ),
          Status.MALFORMED_HEADER,
          `${name} seal rejects raw non-canonical AAD`,
        );
        assertCtaiStatus(
          () =>
            ctai.openAuthenticatedObjectExpanded(
              suite,
              recipExpanded,
              sender.vk,
              env,
              rawNonCanonical,
              { policy, minEpoch: 2 },
            ),
          Status.MALFORMED_HEADER,
          `${name} open rejects raw non-canonical AAD`,
        );
        assertCtaiStatus(
          () =>
            ctai.verifySteReceipt(
              suite,
              sender.vk,
              recip.ek,
              plaintext,
              rawNonCanonical,
              receipt,
              {
                policy,
                minEpoch: 2,
              },
            ),
          Status.MALFORMED_HEADER,
          `${name} verifySteReceipt rejects raw non-canonical AAD`,
        );

        // Unsigned downgrade structurally rejected with POLICY_VIOLATION
        const unsignedEnv = ctai.seal({
          suite,
          policy,
          minEpoch: 2,
          requireSenderSignature: false,
          recipientEk: recip.ek,
          plaintext: pt,
          aad: ctxAlphaAad,
        });
        assertCtaiStatus(
          () =>
            ctai.openAuthenticatedObjectExpanded(
              suite,
              recipExpanded,
              sender.vk,
              unsignedEnv,
              ctxAlpha,
              { policy, minEpoch: 2 },
            ),
          Status.POLICY_VIOLATION,
          `${name} openAuthenticatedObjectExpanded rejects unsigned downgrade`,
        );
        assertCtaiStatus(
          () =>
            ctai.openAuthenticatedObjectExpandedWithReceipt(
              suite,
              recipExpanded,
              sender.vk,
              unsignedEnv,
              ctxAlpha,
              { policy, minEpoch: 2 },
            ),
          Status.POLICY_VIOLATION,
          `${name} openAuthenticatedObjectExpandedWithReceipt rejects unsigned downgrade`,
        );

        // Tenant swap rejected on open & verifySteReceipt
        assertCtaiStatus(
          () =>
            ctai.openAuthenticatedObjectExpanded(suite, recipExpanded, sender.vk, env, ctxBeta, {
              policy,
              minEpoch: 2,
            }),
          Status.AUTHENTICATION_FAILED,
          `${name} open rejects tenant swap`,
        );
        assertCtaiStatus(
          () =>
            ctai.verifySteReceipt(suite, sender.vk, recip.ek, plaintext, ctxBeta, receipt, {
              policy,
              minEpoch: 2,
            }),
          Status.AUTHENTICATION_FAILED,
          `${name} verifySteReceipt rejects tenant swap`,
        );

        // Tampered receipt, tampered plaintext, and wrong sender VK rejected
        const tamperedReceipt = receipt.slice();
        tamperedReceipt[tamperedReceipt.length - 1] ^= 0x01;
        assertCtaiStatus(
          () =>
            ctai.verifySteReceipt(
              suite,
              sender.vk,
              recip.ek,
              plaintext,
              ctxAlpha,
              tamperedReceipt,
              {
                policy,
                minEpoch: 2,
              },
            ),
          Status.AUTHENTICATION_FAILED,
          `${name} verifySteReceipt rejects tampered receipt`,
        );
        assertCtaiStatus(
          () =>
            ctai.verifySteReceipt(
              suite,
              sender.vk,
              recip.ek,
              'tampered-pt',
              ctxAlpha,
              receipt,
              {
                policy,
                minEpoch: 2,
              },
            ),
          Status.AUTHENTICATION_FAILED,
          `${name} verifySteReceipt rejects tampered plaintext`,
        );
        assertCtaiStatus(
          () =>
            ctai.verifySteReceipt(
              suite,
              otherSender.vk,
              recip.ek,
              plaintext,
              ctxAlpha,
              receipt,
              {
                policy,
                minEpoch: 2,
              },
            ),
          Status.AUTHENTICATION_FAILED,
          `${name} verifySteReceipt rejects wrong sender VK`,
        );
      } finally {
        recipExpanded.close();
        senderPrepared.close();
        recip.zeroize();
        otherRecip.zeroize();
        sender.zeroize();
        otherSender.zeroize();
      }
    }
  });

  it('stages 0x04 streams atomically and rejects truncation, tampering, and over-cap buffers across 0x0102 and 0x0201', () => {
    const matrix = [
      { suite: Suite.SOVEREIGN_MAX_FRODO, policy: Policy.PRODUCTION_V1_SOVEREIGN, name: '0x0102' },
      { suite: Suite.INTEROP_XWING, policy: Policy.PRODUCTION_V1_COMPACT, name: '0x0201' },
    ];

    for (const { suite, policy, name } of matrix) {
      const recip = ctai.kemKeygen({ suite, epoch: 1 });
      const ctx = ExpectedContext.standardObjectV1({
        tenant: 'stream-tenant',
        application: 'media-vault',
        purpose: 'upload',
        record_type: 'blob',
        object_id: `stream-${name}`,
        policy_version: '2026.1',
      });
      const ctxAad = ctx.toCanonicalAad(ctai);

      const sealer = ctai.createStreamSealer({
        suite,
        policy,
        minEpoch: 1,
        recipientEk: recip.ek,
        aad: ctxAad,
      });
      const c0 = sealer.sealChunk('alpha|', false);
      const c1 = sealer.sealChunk('beta|', false);
      const c2 = sealer.sealChunk('gamma', true);
      sealer.close();

      try {
        // Happy path + closing ExpandedKemKey before pushChunk (proving internal Arc retention)
        const dk1 = ctai.expandKemKey({ seed: recip.seed, suite, epoch: 1 });
        const atomic = ctai.openAtomicStreamExpanded(suite, dk1, ctx, policy, 0);
        dk1.close();
        try {
          assert.equal(atomic.pushChunk(c0), false);
          assert.equal(atomic.pushChunk(c1), false);
          assert.equal(atomic.pushChunk(c2), true);
          const committed = atomic.finishAndCommit();
          assert.equal(decoder.decode(committed), 'alpha|beta|gamma');
          // Double commit rejected
          assertCtaiStatus(
            () => atomic.finishAndCommit(),
            Status.STREAM_STATE_VIOLATION,
            `${name} atomic double commit rejected`,
          );
        } finally {
          atomic.close();
          atomic.close();
        }

        // Truncated stream rejected on finishAndCommit
        const dk2 = ctai.expandKemKey({ seed: recip.seed, suite, epoch: 1 });
        try {
          const trunc = ctai.openAtomicStreamExpanded({
            suite,
            policy,
            minEpoch: 1,
            recipientKey: dk2,
            expectedContext: ctx,
            maxOutputBytes: 4096,
          });
          try {
            assert.equal(trunc.pushChunk(c0), false);
            assertCtaiStatus(
              () => trunc.finishAndCommit(),
              Status.STREAM_STATE_VIOLATION,
              `${name} truncated atomic stream rejected`,
            );
            assertCtaiStatus(
              () => trunc.pushChunk(c1),
              Status.STREAM_STATE_VIOLATION,
              `${name} poisoned atomic stream rejects further pushChunk`,
            );
          } finally {
            trunc.close();
          }

          // Tampered chunk rejected and poisons opener
          const badOpener = ctai.openAtomicStreamExpanded(suite, dk2, ctx, policy);
          try {
            assert.equal(badOpener.pushChunk(c0), false);
            const tamperedC1 = c1.slice();
            tamperedC1[tamperedC1.length - 1] ^= 0x01;
            assertCtaiStatus(
              () => badOpener.pushChunk(tamperedC1),
              Status.AUTHENTICATION_FAILED,
              `${name} tampered atomic chunk rejected`,
            );
            assertCtaiStatus(
              () => badOpener.finishAndCommit(),
              Status.STREAM_STATE_VIOLATION,
              `${name} poisoned atomic stream rejects finishAndCommit`,
            );
          } finally {
            badOpener.close();
          }

          // Budget cap exceeded & > 256 MiB rejected & raw AAD rejected
          const tinyCap = ctai.openAtomicStreamExpanded(suite, dk2, ctx, policy, 8);
          try {
            assert.equal(tinyCap.pushChunk(c0), false);
            assertCtaiStatus(
              () => tinyCap.pushChunk(c1),
              Status.STREAM_STATE_VIOLATION,
              `${name} atomic stream over maxOutputBytes rejected`,
            );
          } finally {
            tinyCap.close();
          }

          assertCtaiStatus(
            () => ctai.openAtomicStreamExpanded(suite, dk2, ctx, policy, 256 * 1024 * 1024 + 1),
            Status.INVALID_ARGUMENT,
            `${name} atomic stream maxOutputBytes > 256 MiB rejected`,
          );
          assertCtaiStatus(
            () =>
              ctai.openAtomicStreamExpanded({
                suite,
                policy,
                minEpoch: 1,
                recipientKey: dk2,
                expectedContext: ctx,
                maxOutputBytes: 256 * 1024 * 1024 + 1,
              }),
            Status.INVALID_ARGUMENT,
            `${name} atomic stream options maxOutputBytes > 256 MiB rejected`,
          );
          assertCtaiStatus(
            () => ctai.openAtomicStreamExpanded(suite, dk2, encoder.encode('raw-aad'), policy),
            Status.MALFORMED_HEADER,
            `${name} atomic stream rejects raw non-canonical AAD`,
          );
          assertCtaiStatus(
            () =>
              ctai.openAtomicStreamExpanded({
                suite,
                policy,
                minEpoch: 1,
                requireSenderSignature: true,
                recipientKey: dk2,
                expectedContext: ctx,
              }),
            Status.POLICY_VIOLATION,
            `${name} atomic stream options requireSenderSignature: true fails closed with POLICY_VIOLATION`,
          );
          assertCtaiStatus(
            () =>
              ctai.openAtomicStreamExpanded(suite, dk2, ctx, {
                policy,
                minEpoch: 1,
                requireSenderSignature: true,
              }),
            Status.POLICY_VIOLATION,
            `${name} atomic stream positional requireSenderSignature: true fails closed with POLICY_VIOLATION`,
          );
          assertCtaiStatus(
            () =>
              ctai.openAtomicStreamExpanded({
                suite,
                policy,
                minEpoch: 1,
                requireSenderSignature: 'yes',
                recipientKey: dk2,
                expectedContext: ctx,
              }),
            Status.INVALID_ARGUMENT,
            `${name} atomic stream rejects non-boolean requireSenderSignature`,
          );
        } finally {
          dk2.close();
        }
      } finally {
        recip.zeroize();
      }
    }
  });

  it('verifies 0x03 Signed envelopes with verifySignedFaultHardened across 0x0102 and 0x0201', () => {
    const matrix = [
      { suite: Suite.SOVEREIGN_MAX_FRODO, policy: Policy.PRODUCTION_V1_SOVEREIGN, name: '0x0102' },
      { suite: Suite.INTEROP_XWING, policy: Policy.PRODUCTION_V1_COMPACT, name: '0x0201' },
    ];

    for (const { suite, policy, name } of matrix) {
      const signer = ctai.sigKeygen({ suite, epoch: 3 });
      const msg = encoder.encode(`fault-hardened-payload-${name}`);
      const ctx = ExpectedContext.custom({ purpose: 'manifest', suite: name }, 1);
      const aad = ctx.toCanonicalAad(ctai);

      try {
        // Attached
        const attached = ctai.sign({
          suite,
          policy,
          minEpoch: 3,
          senderSeed: signer.seed,
          senderEpoch: 3,
          message: msg,
          aad,
          detached: false,
        });
        const recoveredPos = ctai.verifySignedFaultHardened(
          suite,
          signer.vk,
          attached,
          ctx,
          { policy, minEpoch: 3 },
        );
        assert.deepEqual(recoveredPos, msg);

        const recoveredOpt = ctai.verifySignedFaultHardened({
          suite,
          policy,
          minEpoch: 3,
          senderVk: signer.vk,
          envelope: attached,
          aad,
        });
        assert.deepEqual(recoveredOpt, msg);

        const tamperedAttached = attached.slice();
        tamperedAttached[tamperedAttached.length - 1] ^= 0x40;
        assertCtaiStatus(
          () =>
            ctai.verifySignedFaultHardened(suite, signer.vk, tamperedAttached, aad, {
              policy,
              minEpoch: 3,
            }),
          Status.AUTHENTICATION_FAILED,
          `${name} fault-hardened attached tamper rejected`,
        );

        // Detached (non-empty and empty 0-byte payload)
        const detached = ctai.sign({
          suite,
          policy,
          minEpoch: 3,
          senderSeed: signer.seed,
          senderEpoch: 3,
          message: msg,
          aad,
          detached: true,
        });
        const detOut = ctai.verifySignedFaultHardened(
          suite,
          signer.vk,
          detached,
          aad,
          { policy, minEpoch: 3 },
          msg,
        );
        assert.equal(detOut.byteLength, 0);

        assertCtaiStatus(
          () =>
            ctai.verifySignedFaultHardened(
              suite,
              signer.vk,
              detached,
              aad,
              { policy, minEpoch: 3 },
              'tampered-detached',
            ),
          Status.AUTHENTICATION_FAILED,
          `${name} fault-hardened detached tamper rejected`,
        );
        assertCtaiStatus(
          () =>
            ctai.verifySignedFaultHardened(suite, signer.vk, detached, aad, {
              policy,
              minEpoch: 3,
            }),
          Status.MALFORMED_HEADER,
          `${name} fault-hardened detached missing payload rejected`,
        );

        const emptyDet = ctai.sign({
          suite,
          policy,
          minEpoch: 3,
          senderSeed: signer.seed,
          senderEpoch: 3,
          message: new Uint8Array(0),
          aad,
          detached: true,
        });
        const emptyOut = ctai.verifySignedFaultHardened(
          suite,
          signer.vk,
          emptyDet,
          aad,
          { policy, minEpoch: 3 },
          new Uint8Array(0),
        );
        assert.equal(emptyOut.byteLength, 0);
      } finally {
        signer.zeroize();
      }
    }
  });

  it('frees native WASM handles without leaking when FinalizationRegistry.register throws', async () => {
    const freshCtai = await initCtai();
    const suite = Suite.INTEROP_XWING;
    const pol = Policy.INTEROP_XWING;
    const kemKp = freshCtai.kemKeygen({ suite, epoch: 1 });
    const sigKp = freshCtai.sigKeygen({ suite, epoch: 1 });
    const ctx = ExpectedContext.standardObjectV1({
      tenant: 'leak-guard',
      application: 'wasm-sdk',
      purpose: 'handle-test',
      record_type: 'obj',
      object_id: 'obj-1',
      policy_version: 'v1',
    });

    const origRegister = FinalizationRegistry.prototype.register;
    const assertFreesHandleOnRegisterThrow = (label, createAndReturnDisposable) => {
      let thrownHandle = 0;
      let reusedHandle = 0;
      let shouldThrow = true;
      FinalizationRegistry.prototype.register = function patchedRegister(target, heldValue, token) {
        if (shouldThrow) {
          shouldThrow = false;
          thrownHandle = heldValue;
          throw new Error(`simulated-register-failure:${label}`);
        }
        reusedHandle = heldValue;
        return origRegister.call(this, target, heldValue, token);
      };
      let obj = null;
      try {
        assert.throws(
          () => createAndReturnDisposable(),
          new RegExp(`simulated-register-failure:${label}`),
          `${label} should propagate FinalizationRegistry error`,
        );
        obj = createAndReturnDisposable();
        assert.notEqual(thrownHandle, 0, `${label} should capture leaked candidate handle`);
        assert.notEqual(reusedHandle, 0, `${label} should capture subsequent handle`);
        assert.equal(
          reusedHandle & 0x3fff,
          thrownHandle & 0x3fff,
          `${label} must free handle on constructor failure so the same slab slot is reused`,
        );
        assert.equal(
          reusedHandle >>> 14,
          (thrownHandle >>> 14) + 1,
          `${label} reused slab slot must carry incremented generation`,
        );
      } finally {
        FinalizationRegistry.prototype.register = origRegister;
        if (obj && typeof obj.close === 'function') {
          obj.close();
        }
      }
    };

    const liveKem = freshCtai.expandKemKey({ seed: kemKp.seed, suite, epoch: 1 });
    const liveSig = freshCtai.prepareSigKey({ seed: sigKp.seed, suite, epoch: 1 });
    const liveBatch = freshCtai.merkleSignBatchPrepared({
      suite,
      policy: pol,
      minEpoch: 1,
      signerKey: liveSig,
      messages: ['m0', 'm1'],
    });
    const merkleHdr = liveBatch.headerWire();

    try {
      assertFreesHandleOnRegisterThrow('expandKemKey', () =>
        freshCtai.expandKemKey({ seed: kemKp.seed, suite, epoch: 1 }),
      );
      assertFreesHandleOnRegisterThrow('prepareSigKey', () =>
        freshCtai.prepareSigKey({ seed: sigKp.seed, suite, epoch: 1 }),
      );
      assertFreesHandleOnRegisterThrow('createStreamSealer', () =>
        freshCtai.createStreamSealer({ suite, policy: pol, minEpoch: 1, recipientEk: kemKp.ek }),
      );
      assertFreesHandleOnRegisterThrow('createStreamOpener', () =>
        freshCtai.createStreamOpener({
          suite,
          policy: pol,
          minEpoch: 1,
          recipientSeed: kemKp.seed,
          recipientEpoch: 1,
        }),
      );
      assertFreesHandleOnRegisterThrow('streamOpenerNewExpanded', () =>
        freshCtai.streamOpenerNewExpanded({ recipientKey: liveKem, policy: pol, minEpoch: 1 }),
      );
      assertFreesHandleOnRegisterThrow('openAtomicStreamExpanded', () =>
        freshCtai.openAtomicStreamExpanded(suite, liveKem, ctx, { policy: pol, minEpoch: 1 }),
      );
      assertFreesHandleOnRegisterThrow('sessionInitiate', () => {
        const res = freshCtai.sessionInitiate({
          suite,
          policy: pol,
          minEpoch: 1,
          responderEk: kemKp.ek,
        });
        return res.pending;
      });
      const initForAccept = freshCtai.sessionInitiate({
        suite,
        policy: pol,
        minEpoch: 1,
        responderEk: kemKp.ek,
      });
      try {
        assertFreesHandleOnRegisterThrow('sessionAcceptExpanded', () => {
          const res = freshCtai.sessionAcceptExpanded({
            suite,
            policy: pol,
            minEpoch: 1,
            responderKey: liveKem,
            clientHello: initForAccept.clientHello,
          });
          return res.channel;
        });
      } finally {
        initForAccept.pending.close();
      }
      assertFreesHandleOnRegisterThrow('merkleSignBatchPrepared', () =>
        freshCtai.merkleSignBatchPrepared({
          suite,
          policy: pol,
          minEpoch: 1,
          signerKey: liveSig,
          messages: ['leaf-a'],
        }),
      );
      assertFreesHandleOnRegisterThrow('merkleVerifyHeader', () =>
        freshCtai.merkleVerifyHeader({
          suite,
          policy: pol,
          minEpoch: 1,
          senderVk: sigKp.vk,
          headerWire: merkleHdr,
        }),
      );

      // SessionPending.finish and SessionChannel.initiatePqRekey handle-wrap leak checks
      const hs1 = freshCtai.sessionInitiate({ suite, policy: pol, minEpoch: 1, responderEk: kemKp.ek });
      const acc1 = freshCtai.sessionAcceptExpanded({
        suite,
        policy: pol,
        minEpoch: 1,
        responderKey: liveKem,
        clientHello: hs1.clientHello,
      });
      const hs2 = freshCtai.sessionInitiate({ suite, policy: pol, minEpoch: 1, responderEk: kemKp.ek });
      const acc2 = freshCtai.sessionAcceptExpanded({
        suite,
        policy: pol,
        minEpoch: 1,
        responderKey: liveKem,
        clientHello: hs2.clientHello,
      });
      let firstFinish = true;
      try {
        assertFreesHandleOnRegisterThrow('sessionFinishInitiator', () => {
          if (firstFinish) {
            firstFinish = false;
            return hs1.pending.finish(acc1.serverHello);
          }
          return hs2.pending.finish(acc2.serverHello);
        });
      } finally {
        hs1.pending.close();
        acc1.channel.close();
        hs2.pending.close();
        acc2.channel.close();
      }

      const rkInit = freshCtai.sessionInitiate({ suite, policy: pol, minEpoch: 1, responderEk: kemKp.ek });
      const rkAcc = freshCtai.sessionAcceptExpanded({
        suite,
        policy: pol,
        minEpoch: 1,
        responderKey: liveKem,
        clientHello: rkInit.clientHello,
      });
      const rkChan = rkInit.pending.finish(rkAcc.serverHello);
      try {
        assertFreesHandleOnRegisterThrow('sessionInitiatePqRekey', () => {
          const res = rkChan.initiatePqRekey({ policy: pol, minEpoch: 1, peerEk: kemKp.ek });
          return res.pendingRekey;
        });
      } finally {
        rkChan.close();
        rkAcc.channel.close();
        rkInit.pending.close();
      }
    } finally {
      liveBatch.close();
      liveKem.close();
      liveSig.close();
      kemKp.zeroize();
      sigKp.zeroize();
    }
  });

  it('enforces ctqc.prod.v1 presets in createProductionV1Client and roundtrips 0x0102/0x0201', async () => {
    assert.deepEqual(PRODUCTION_V1_PRESETS, [
      Policy.PRODUCTION_V1_SOVEREIGN,
      Policy.PRODUCTION_V1_COMPACT,
      Policy.PRODUCTION_V1_ANY,
    ]);

    for (const badPolicy of [
      Policy.SOVEREIGN_MAX,
      Policy.SOVEREIGN_MAX_NON_LATTICE,
      Policy.INTEROP_XWING,
      Policy.CNSA2_STRICT_OPT_IN,
      Policy.SOVEREIGN_BALANCED_NON_MRAE,
      Policy.SOVEREIGN_STREAM_HFT,
    ]) {
      await assert.rejects(
        () => createProductionV1Client({ client: ctai, policy: badPolicy }),
        (err) => err instanceof CtaiError && err.code === Status.POLICY_VIOLATION,
        `createProductionV1Client must reject non-PRODUCTION_V1 policy ${badPolicy}`,
      );
    }

    const defaultClient = await createProductionV1Client({ client: ctai });
    assert.equal(defaultClient.policy, Policy.PRODUCTION_V1_SOVEREIGN);
    assert.equal(defaultClient.defaultSuite, Suite.SOVEREIGN_MAX_FRODO);

    const matrix = [
      {
        policy: Policy.PRODUCTION_V1_SOVEREIGN,
        suite: Suite.SOVEREIGN_MAX_FRODO,
        disallowedSuite: Suite.INTEROP_XWING,
        name: '0x0102',
      },
      {
        policy: Policy.PRODUCTION_V1_COMPACT,
        suite: Suite.INTEROP_XWING,
        disallowedSuite: Suite.SOVEREIGN_MAX_FRODO,
        name: '0x0201',
      },
    ];

    for (const { policy, suite, disallowedSuite, name } of matrix) {
      const prod = await createProductionV1Client({ client: ctai, policy, minEpoch: 2 });
      const recip = prod.kemKeygen();
      const sender = prod.sigKeygen();
      const recipDk = prod.expandKemKey({ seed: recip.seed });
      const senderPrep = prod.prepareSigKey({ seed: sender.seed });
      const ctx = ExpectedContext.standardObjectV1({
        tenant: 'prod-v1-tenant',
        application: 'sdk-ergonomics',
        purpose: 'roundtrip',
        record_type: 'record',
        object_id: `prod-${name}`,
        policy_version: '1',
      });
      const pt = encoder.encode(`prod-v1-client-${name}`);

      try {
        assert.equal(recip.suite, suite);
        assert.equal(recip.epoch, 2);

        // Authenticated object + receipt
        const authEnv = prod.sealAuthenticatedObject({
          recipientEk: recip.ek,
          senderKey: senderPrep,
          plaintext: pt,
          expectedContext: ctx,
        });
        assert.deepEqual(
          prod.openAuthenticatedObject({
            recipientKey: recipDk,
            expectedSenderVk: sender.vk,
            envelope: authEnv,
            expectedContext: ctx,
          }),
          pt,
        );
        const openedWithReceipt = prod.openAuthenticatedObjectWithReceipt({
          recipientKey: recipDk,
          expectedSenderVk: sender.vk,
          envelope: authEnv,
          expectedContext: ctx,
        });
        assert.deepEqual(openedWithReceipt.plaintext, pt);
        prod.verifySteReceipt({
          senderVk: sender.vk,
          expectedRecipientEk: recip.ek,
          plaintext: openedWithReceipt.plaintext,
          expectedContext: ctx,
          receipt: openedWithReceipt.receipt,
        });

        // 0x01 seal/open + 0x03 sign/verify/verifySignedFaultHardened + 0x04 atomic stream
        const sealed = prod.seal({
          recipientEk: recip.ek,
          senderSeed: sender.seed,
          senderEpoch: 2,
          requireSenderSignature: true,
          plaintext: pt,
          aad: 'prod-aad',
        });
        assert.deepEqual(
          prod.open({
            recipientSeed: recip.seed,
            recipientEpoch: 2,
            expectedSenderVk: sender.vk,
            requireSenderSignature: true,
            envelope: sealed,
            aad: 'prod-aad',
          }),
          pt,
        );
        const signed = prod.sign({
          senderSeed: sender.seed,
          senderEpoch: 2,
          message: pt,
          aad: 'prod-sig-aad',
        });
        assert.deepEqual(
          prod.verify({ senderVk: sender.vk, envelope: signed, aad: 'prod-sig-aad' }),
          pt,
        );
        assert.deepEqual(
          prod.verifySignedFaultHardened({
            senderVk: sender.vk,
            envelope: signed,
            aad: 'prod-sig-aad',
          }),
          pt,
        );

        const ctxAad = prod.encodeCanonicalContext(ctx);
        const sealer = prod.createStreamSealer({ recipientEk: recip.ek, aad: ctxAad });
        let chunk;
        try {
          chunk = sealer.sealChunk(pt, true);
        } finally {
          sealer.close();
        }
        const atomic = prod.openAtomicStreamExpanded({
          recipientKey: recipDk,
          expectedContext: ctx,
        });
        try {
          assert.equal(atomic.pushChunk(chunk), true);
          assert.deepEqual(atomic.finishAndCommit(), pt);
        } finally {
          atomic.close();
        }

        // Cross-suite & policy-downgrade attempts rejected
        const wrongRecip = ctai.kemKeygen({ suite: disallowedSuite, epoch: 2 });
        try {
          assertCtaiStatus(
            () =>
              prod.seal({
                suite: disallowedSuite,
                recipientEk: wrongRecip.ek,
                plaintext: pt,
              }),
            Status.POLICY_VIOLATION,
            `${name} ProductionV1Client rejects disallowed suite`,
          );
          assertCtaiStatus(
            () =>
              prod.seal({
                policy: Policy.SOVEREIGN_MAX,
                recipientEk: recip.ek,
                plaintext: pt,
              }),
            Status.POLICY_VIOLATION,
            `${name} ProductionV1Client rejects caller policy override`,
          );
        } finally {
          wrongRecip.zeroize();
        }
      } finally {
        recipDk.close();
        senderPrep.close();
        recip.zeroize();
        sender.zeroize();
      }
    }
  });
});
