import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { describe, it } from 'node:test';
import {
  CtaiError,
  EnvelopeFlags,
  EnvelopeType,
  Policy,
  RecipientMode,
  SEED_BYTES,
  Status,
  Suite,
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
});
