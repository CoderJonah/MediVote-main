// Sealed boxes: a port of tests/unit/test_kem.py.  HKDF and AES-GCM are
// re-implemented here with node:crypto (OpenSSL), independently of the Web
// Crypto calls in kem.mjs, to pin salt, info, aad, nonce and proof binding.

import assert from 'node:assert/strict';
import { createCipheriv, createDecipheriv, createHmac } from 'node:crypto';
import test from 'node:test';

import { canonicalBytes, canonicalLoads, taggedHash } from '../js/medivote/codec.mjs';
import { CryptoError, InvalidPoint, InvalidProof } from '../js/medivote/errors.mjs';
import { G, INFINITY, N, randomBytes, randomScalar } from '../js/medivote/group.mjs';
import { concatBytes, sha256 } from '../js/medivote/hash.mjs';
import {
  KEY_BYTES,
  MAX_CIPHERTEXT_BYTES,
  MAX_PLAINTEXT_BYTES,
  PAD_PREFIX_BYTES,
  SealedBox,
  TAG_BYTES,
  openBox,
  openWithSharedPoint,
  pad,
  seal,
  sharedPoint,
  unpad,
  verifyBox,
} from '../js/medivote/kem.mjs';
import { SigmaProof, dleqProve, dleqVerify, schnorrProve, schnorrVerify } from '../js/medivote/sigma.mjs';
import { be32, fromHex, rejectsCrypto, stuck, throwsCrypto, toHex, u, withRandom } from './helpers.mjs';

const CTX = u('election-1/ballot/key-image-01');
const MSG = u('ranking: 3,1,2');
const ZERO_NONCE = new Uint8Array(12);

function keypair() {
  const k = randomScalar();
  return [k, G.mul(k)];
}

/** HKDF-SHA256 (RFC 5869) for one 32-byte block, written out independently. */
function hkdf(ikm, salt, info) {
  const prk = createHmac('sha256', salt).update(ikm).digest();
  return new Uint8Array(createHmac('sha256', prk).update(info).update(Uint8Array.of(1)).digest());
}

function specKey(shared, ephemeral, recipient, context) {
  const salt = taggedHash('medivote/kem/salt', ephemeral.toBytes(), recipient.toBytes(), context);
  return hkdf(shared.toBytes(), salt, u('medivote/kem/key'));
}

function specAad(ephemeral, recipient, context) {
  return taggedHash('medivote/kem/aad', ephemeral.toBytes(), recipient.toBytes(), context);
}

function specPokContext(recipient, context, ciphertext) {
  return taggedHash('medivote/kem/pok', recipient.toBytes(), context, ciphertext);
}

function gcmEncrypt(key, nonce, plaintext, aad) {
  const cipher = createCipheriv('aes-256-gcm', key, nonce);
  cipher.setAAD(aad);
  return new Uint8Array(Buffer.concat([cipher.update(plaintext), cipher.final(), cipher.getAuthTag()]));
}

function gcmDecrypt(key, nonce, ciphertext, aad) {
  const decipher = createDecipheriv('aes-256-gcm', key, nonce);
  decipher.setAAD(aad);
  decipher.setAuthTag(ciphertext.subarray(ciphertext.length - 16));
  return new Uint8Array(Buffer.concat([decipher.update(ciphertext.subarray(0, ciphertext.length - 16)),
    decipher.final()]));
}

/** A box from a dishonest sealer: the proof is genuine (they know r), the ciphertext is theirs. */
function forge(recipient, context, ciphertext, r = null) {
  r = r ?? randomScalar();
  return new SealedBox(G.mul(r), ciphertext, schnorrProve(r, specPokContext(recipient, context, ciphertext)));
}

async function assertRejected(secret, recipient, box, context = CTX) {
  assert.equal(verifyBox(recipient, box, context), false);
  await rejectsCrypto(() => openBox(secret, box, context), InvalidProof);
  await rejectsCrypto(() => openWithSharedPoint(recipient, G.mul(7n), box, context), InvalidProof);
}

/** Rejects with a CryptoError that is *not* an InvalidProof: authentication, not verification. */
async function rejectsAuthentication(fn) {
  await assert.rejects(fn, (error) => {
    assert.ok(error instanceof CryptoError && !(error instanceof InvalidProof), `${error?.name}: ${error?.message}`);
    return true;
  });
}

// -- honest path -------------------------------------------------------------------

test('round trip', async () => {
  for (const size of [0, 1, 15, 16, 17, 1000]) {
    const [k, K] = keypair();
    const message = randomBytes(size);
    const box = await seal(K, message, CTX);
    assert.ok(box.ciphertext instanceof Uint8Array && box.ciphertext.length === size + 16);
    assert.equal(verifyBox(K, box, CTX), true);
    assert.deepEqual(await openBox(k, box, CTX), message);
  }
  assert.ok(TAG_BYTES === 16 && KEY_BYTES === 32 && PAD_PREFIX_BYTES === 2);
  assert.ok(MAX_PLAINTEXT_BYTES === 65536 && MAX_CIPHERTEXT_BYTES === 65552);
});

test('open via secret and via shared point agree', async () => {
  const [k, K] = keypair();
  const box = await seal(K, MSG, CTX);
  const shared = sharedPoint(k, box);
  assert.ok(shared.equals(box.ephemeral.mul(k)) && !shared.isInfinity);
  assert.deepEqual(await openWithSharedPoint(K, shared, box, CTX), MSG);
  assert.deepEqual(await openBox(k, box, CTX), MSG);
});

test('sealing is randomised and hides the plaintext', async () => {
  const [, K] = keypair();
  const message = u('the same ballot '.repeat(8));
  const a = await seal(K, message, CTX);
  const b = await seal(K, message, CTX);
  assert.ok(!a.ephemeral.equals(b.ephemeral) && toHex(a.ciphertext) !== toHex(b.ciphertext));
  assert.ok(!a.proof.equals(b.proof) && !a.equals(b));
  assert.ok(!toHex(a.ciphertext).includes(toHex(message.subarray(0, 16))));
});

test('the construction matches the specification', async () => {
  // Decrypt with independently written HKDF / AES-GCM.
  const [k, K] = keypair();
  const box = await seal(K, MSG, CTX);
  const shared = box.ephemeral.mul(k);
  const key = specKey(shared, box.ephemeral, K, CTX);
  assert.deepEqual(gcmDecrypt(key, ZERO_NONCE, box.ciphertext, specAad(box.ephemeral, K, CTX)), MSG);
  assert.equal(schnorrVerify(box.ephemeral, box.proof, specPokContext(K, CTX, box.ciphertext)), true);
  // and the other direction: a box built from the specification alone opens
  const r = randomScalar();
  const R = G.mul(r);
  const ct = gcmEncrypt(specKey(K.mul(r), R, K, CTX), ZERO_NONCE, MSG, specAad(R, K, CTX));
  const built = new SealedBox(R, ct, schnorrProve(r, specPokContext(K, CTX, ct)));
  assert.equal(verifyBox(K, built, CTX), true);
  assert.deepEqual(await openBox(k, built, CTX), MSG);
});

test('threshold-style opening from combined shares', async () => {
  // Trustees holding additive shares of k each publish share * R; the sum opens the box.
  const [a, b, c] = [randomScalar(), randomScalar(), randomScalar()];
  const K = G.mul((a + b + c) % N);
  const box = await seal(K, MSG, CTX);
  assert.equal(verifyBox(K, box, CTX), true);
  const combined = sharedPoint(a, box).add(sharedPoint(b, box)).add(sharedPoint(c, box));
  assert.deepEqual(await openWithSharedPoint(K, combined, box, CTX), MSG);
  await rejectsCrypto(() => openWithSharedPoint(K, sharedPoint(a, box).add(sharedPoint(b, box)), box, CTX));
});

test('complaint flow reveals the shared point with a DLEQ proof', async () => {
  // DKG complaint: the recipient reveals S with a DLEQ proof and anyone can open the box.
  const [k, K] = keypair();
  const share = new Uint8Array(32).fill(1);
  const slot = u('dkg/dealer-2/recipient-5');
  const honest = await seal(K, share, slot);
  const S = sharedPoint(k, honest);
  const proof = dleqProve(k, G, honest.ephemeral, u('complaint'));
  assert.equal(dleqVerify(G, K, honest.ephemeral, S, proof, u('complaint')), true);
  assert.deepEqual(await openWithSharedPoint(K, S, honest, slot), share);

  // a dealer who knows r but encrypts garbage: the box verifies, and opening is a clean failure
  const other = u('dkg/dealer-3/recipient-5');
  const cheat = forge(K, other, randomBytes(48));
  assert.equal(verifyBox(K, cheat, other), true);
  await rejectsAuthentication(() => openWithSharedPoint(K, sharedPoint(k, cheat), cheat, other));
  await rejectsAuthentication(() => openBox(k, cheat, other));
});

// -- wrong keys, contexts and recipients -------------------------------------------

test('a wrong secret fails', async () => {
  const [k, K] = keypair();
  const [other] = keypair();
  const box = await seal(K, MSG, CTX);
  await rejectsCrypto(() => openBox(other, box, CTX));
  await rejectsCrypto(() => openBox(((k % (N - 1n)) + 1n), box, CTX));
});

test('a wrong context fails', async () => {
  const [k, K] = keypair();
  const box = await seal(K, MSG, CTX);
  for (const context of [new Uint8Array(0), concatBytes(CTX, Uint8Array.of(0)), CTX.subarray(0, CTX.length - 1),
    u('election-2/ballot/key-image-01')]) {
    await assertRejected(k, K, box, context);
    await rejectsCrypto(() => openWithSharedPoint(K, sharedPoint(k, box), box, context), InvalidProof);
  }
});

test('a wrong recipient fails', async () => {
  const [k, K] = keypair();
  const [k2, K2] = keypair();
  const box = await seal(K, MSG, CTX);
  assert.equal(verifyBox(K2, box, CTX), false);
  await rejectsCrypto(() => openWithSharedPoint(K2, sharedPoint(k, box), box, CTX), InvalidProof);
  await rejectsCrypto(() => openWithSharedPoint(K2, sharedPoint(k2, box), box, CTX), InvalidProof);
  await rejectsCrypto(() => openBox(k2, box, CTX), InvalidProof);
});

test('a wrong shared point fails authentication, not verification', async () => {
  const [k, K] = keypair();
  const box = await seal(K, MSG, CTX);
  for (const shared of [G.mul(randomScalar()), sharedPoint(k, box).neg(), box.ephemeral, K]) {
    await rejectsAuthentication(() => openWithSharedPoint(K, shared, box, CTX));
  }
  for (const bad of [INFINITY, null, undefined, sharedPoint(k, box).toBytes()]) {
    await rejectsCrypto(() => openWithSharedPoint(K, bad, box, CTX));
  }
});

// -- tampering ---------------------------------------------------------------------

test('a tampered ephemeral point fails', async () => {
  const [k, K] = keypair();
  const box = await seal(K, MSG, CTX);
  for (const ephemeral of [G.mul(randomScalar()), box.ephemeral.neg(), box.ephemeral.add(G), K, G]) {
    await assertRejected(k, K, new SealedBox(ephemeral, box.ciphertext, box.proof));
  }
});

test('every ciphertext bit flip fails', async () => {
  const [k, K] = keypair();
  const box = await seal(K, u('abcd'), CTX);
  assert.equal(box.ciphertext.length, 20);
  for (let position = 0; position < 20; position++) {
    for (let bit = 0; bit < 8; bit++) {
      const flipped = box.ciphertext;
      flipped[position] ^= 1 << bit;
      assert.equal(verifyBox(K, new SealedBox(box.ephemeral, flipped, box.proof), CTX), false);
    }
  }
  for (const position of [0, 3, 4, 19]) { // data, last data byte, first and last tag byte
    const flipped = box.ciphertext;
    flipped[position] ^= 0x80;
    await assertRejected(k, K, new SealedBox(box.ephemeral, flipped, box.proof));
  }
  assert.equal(verifyBox(K, box, CTX), true);
});

test('a truncated or extended ciphertext fails', async () => {
  const [k, K] = keypair();
  const box = await seal(K, MSG, CTX);
  const ct = box.ciphertext;
  for (const ciphertext of [ct.subarray(0, ct.length - 1), ct.subarray(1), concatBytes(ct, Uint8Array.of(0)),
    ct.subarray(0, 16), new Uint8Array(0)]) {
    await assertRejected(k, K, new SealedBox(box.ephemeral, ciphertext, box.proof));
  }
});

test('a tampered proof fails', async () => {
  const [k, K] = keypair();
  const box = await seal(K, MSG, CTX);
  const { c, s } = box.proof;
  const other = (await seal(K, MSG, CTX)).proof;
  const flippedTop = (s ^ (1n << 255n)) < N ? s ^ (1n << 255n) : s ^ 2n;
  const proofs = [
    new SigmaProof((c + 1n) % N, s),
    new SigmaProof(c, (s + 1n) % N),
    new SigmaProof(c ^ 1n, s),
    new SigmaProof(c, flippedTop),
    new SigmaProof(s, c),
    new SigmaProof(c, (N - s) % N),
    new SigmaProof(0n, 0n),
    other,
    schnorrProve(k, specPokContext(K, CTX, box.ciphertext)), // knows k, not r
  ];
  for (const proof of proofs) await assertRejected(k, K, new SealedBox(box.ephemeral, box.ciphertext, proof));
  assert.deepEqual(await openBox(k, box, CTX), MSG); // the untouched box still opens
});

test('a box copied under another context fails verifyBox', async () => {
  const [k, K] = keypair();
  const box = await seal(K, MSG, u('election-1/key-image-aa'));
  assert.equal(verifyBox(K, box, u('election-1/key-image-aa')), true);
  const copied = SealedBox.fromObj(box.toObj()); // an attacker replays the same bytes for their own slot
  await assertRejected(k, K, copied, u('election-1/key-image-bb'));
  await assertRejected(k, K, copied, u('election-2/key-image-aa'));
});

test('a ciphertext replaced by another box\'s ciphertext fails', async () => {
  const [k, K] = keypair();
  const a = await seal(K, u('first message!'), CTX);
  const b = await seal(K, u('second message'), CTX);
  assert.equal(a.ciphertext.length, b.ciphertext.length);
  await assertRejected(k, K, new SealedBox(a.ephemeral, b.ciphertext, a.proof));
  await assertRejected(k, K, new SealedBox(a.ephemeral, b.ciphertext, b.proof));
  await assertRejected(k, K, new SealedBox(b.ephemeral, a.ciphertext, a.proof));
  await assertRejected(k, K, new SealedBox(a.ephemeral, a.ciphertext, b.proof));
});

test('rewrapping a ciphertext with a fresh ephemeral never decrypts', async () => {
  // An attacker can prove knowledge of their own r' for someone else's ciphertext; it must not open.
  const [k, K] = keypair();
  const box = await seal(K, MSG, CTX);
  const rewrapped = forge(K, CTX, box.ciphertext);
  assert.equal(verifyBox(K, rewrapped, CTX), true); // publicly fine ...
  await rejectsAuthentication(() => openBox(k, rewrapped, CTX)); // ... but it authenticates under another key
  await rejectsCrypto(() => openWithSharedPoint(K, sharedPoint(k, rewrapped), rewrapped, CTX));
});

test('open never returns data that fails authentication', async () => {
  // Valid proofs over ciphertexts made with the wrong aad, nonce, salt context or key.
  const [k, K] = keypair();
  const r = randomScalar();
  const R = G.mul(r);
  const key = specKey(K.mul(r), R, K, CTX);
  const aad = specAad(R, K, CTX);
  const good = gcmEncrypt(key, ZERO_NONCE, MSG, aad);
  assert.deepEqual(await openBox(k, forge(K, CTX, good, r), CTX), MSG);
  const otherNonce = new Uint8Array(12);
  otherNonce[11] = 1;
  const wrong = [
    gcmEncrypt(key, ZERO_NONCE, MSG, new Uint8Array(0)), // no associated data
    gcmEncrypt(key, ZERO_NONCE, MSG, specAad(R, K, u('other'))), // aad of another context
    gcmEncrypt(key, otherNonce, MSG, aad), // another nonce
    gcmEncrypt(specKey(K.mul(r), R, K, u('other')), ZERO_NONCE, MSG, aad), // key salted with another context
    gcmEncrypt(hkdf(K.mul(r).toBytes(), new Uint8Array(0), u('medivote/kem/key')), ZERO_NONCE, MSG, aad), // unsalted
    gcmEncrypt(hkdf(K.mul(r).toBytes(), taggedHash('medivote/kem/salt', R.toBytes(), K.toBytes(), CTX),
      u('medivote/kem/other')), ZERO_NONCE, MSG, aad), // another HKDF info
    gcmEncrypt(new Uint8Array(32), ZERO_NONCE, MSG, aad),
    concatBytes(good.subarray(0, good.length - 16), new Uint8Array(16)),
    randomBytes(good.length),
  ];
  for (const ciphertext of wrong) {
    const box = forge(K, CTX, ciphertext, r);
    assert.equal(verifyBox(K, box, CTX), true);
    await rejectsCrypto(() => openBox(k, box, CTX));
    await rejectsCrypto(() => openWithSharedPoint(K, K.mul(r), box, CTX));
  }
});

// -- verifyBox on hostile input ----------------------------------------------------

test('verifyBox enforces the ciphertext size even with a genuine proof', () => {
  const [, K] = keypair();
  assert.equal(verifyBox(K, forge(K, CTX, new Uint8Array(16)), CTX), true);
  assert.equal(verifyBox(K, forge(K, CTX, new Uint8Array(15)), CTX), false);
  assert.equal(verifyBox(K, forge(K, CTX, new Uint8Array(0)), CTX), false);
  assert.equal(verifyBox(K, forge(K, CTX, new Uint8Array(MAX_PLAINTEXT_BYTES + 16)), CTX), true);
  assert.equal(verifyBox(K, forge(K, CTX, new Uint8Array(MAX_PLAINTEXT_BYTES + 17)), CTX), false);
});

test('verifyBox returns false and never throws', async () => {
  const [k, K] = keypair();
  const box = await seal(K, MSG, CTX);
  const { c, s } = box.proof;
  const hostileProofs = [
    new SigmaProof(0n, 0n), new SigmaProof(0n, s), new SigmaProof(c, 0n), new SigmaProof(N, s),
    new SigmaProof(c, N), new SigmaProof(c + N, s), new SigmaProof(c, s + N), new SigmaProof(-1n, s),
    new SigmaProof(c, -s), new SigmaProof(2n ** 300n, 2n ** 300n), new SigmaProof(true, s), new SigmaProof(c, false),
    new SigmaProof(null, s), new SigmaProof(u('c'), 's'), new SigmaProof(1, 2), new SigmaProof(c, undefined),
  ];
  for (const proof of hostileProofs) {
    assert.equal(verifyBox(K, new SealedBox(box.ephemeral, box.ciphertext, proof), CTX), false);
  }
  assert.equal(verifyBox(K, new SealedBox(INFINITY, box.ciphertext, box.proof), CTX), false);
  assert.equal(verifyBox(INFINITY, box, CTX), false);
  const lookalike = { ephemeral: box.ephemeral, ciphertext: box.ciphertext, proof: box.proof };
  const notBoxes = [null, undefined, box.toObj(), [box.ephemeral, box.ciphertext, box.proof], u('box'), lookalike];
  for (const badBox of notBoxes) {
    assert.equal(verifyBox(K, badBox, CTX), false);
  }
  for (const ephemeral of [null, undefined, box.ephemeral.toBytes(), box.ephemeral.toHex(), 5]) {
    assert.equal(verifyBox(K, new SealedBox(ephemeral, box.ciphertext, box.proof), CTX), false);
  }
  for (const ciphertext of [null, undefined, toHex(box.ciphertext), [1, 2, 3], Array.from(box.ciphertext),
    box.ciphertext.buffer, new DataView(box.ciphertext.buffer)]) {
    assert.equal(verifyBox(K, new SealedBox(box.ephemeral, ciphertext, box.proof), CTX), false);
  }
  for (const proof of [null, undefined, [c, s], box.proof.toDict(), { c, s }]) {
    assert.equal(verifyBox(K, new SealedBox(box.ephemeral, box.ciphertext, proof), CTX), false);
  }
  for (const recipient of [null, undefined, K.toBytes(), K.toHex(), k]) {
    assert.equal(verifyBox(recipient, box, CTX), false);
  }
  for (const context of [null, undefined, 'election', 5, [CTX], CTX.buffer]) {
    assert.equal(verifyBox(K, box, context), false);
  }
  assert.equal(verifyBox(K, box, Buffer.from(CTX)), true);
  assert.equal(verifyBox(K, new SealedBox(box.ephemeral, Buffer.from(box.ciphertext), box.proof), CTX), true);
});

test('a box cannot be a trivial function of the recipient key', async () => {
  // Ephemeral points with a known relation to K but no known discrete log are useless.
  const [k, K] = keypair();
  const box = await seal(K, MSG, CTX);
  for (const ephemeral of [K, K.neg(), K.add(G)]) {
    await assertRejected(k, K, new SealedBox(ephemeral, box.ciphertext, box.proof));
  }
});

test('a box is immutable and keeps its own copy of the ciphertext', async () => {
  const [k, K] = keypair();
  const box = await seal(K, MSG, CTX);
  const view = box.ciphertext;
  view.fill(0);
  assert.notEqual(toHex(box.ciphertext), toHex(view));
  assert.deepEqual(await openBox(k, box, CTX), MSG);
  const source = box.ciphertext;
  const rebuilt = new SealedBox(box.ephemeral, source, box.proof);
  source.fill(0xff);
  assert.equal(verifyBox(K, rebuilt, CTX), true);
  assert.ok(rebuilt.equals(box) && Object.isFrozen(box));
  assert.throws(() => {
    box.ephemeral = G;
  }, TypeError);
  assert.throws(() => {
    box.ciphertext = new Uint8Array(16);
  }, TypeError);
  assert.ok(!box.equals(null) && !box.equals(box.toObj()));
  assert.ok(!box.equals(new SealedBox(G, box.ciphertext, box.proof)));
  assert.ok(!box.equals(new SealedBox(box.ephemeral, box.ciphertext.subarray(1), box.proof)));
  assert.ok(!box.equals(new SealedBox(box.ephemeral, box.ciphertext, new SigmaProof(1n, 1n))));
});

// -- argument checking -------------------------------------------------------------

test('seal rejects bad arguments', async () => {
  const [, K] = keypair();
  for (const recipient of [INFINITY, null, undefined, K.toBytes(), K.toHex(), 5]) {
    await rejectsCrypto(() => seal(recipient, MSG, CTX));
  }
  for (const plaintext of [null, undefined, 'text', 5, [1, 2], MSG.buffer]) {
    await rejectsCrypto(() => seal(K, plaintext, CTX));
  }
  for (const context of [null, undefined, 'ctx', 5, CTX.buffer]) await rejectsCrypto(() => seal(K, MSG, context));
});

test('seal accepts Buffers and views', async () => {
  const [k, K] = keypair();
  const padded = concatBytes(Uint8Array.of(7, 7, 7), MSG, Uint8Array.of(7));
  const box = await seal(K, padded.subarray(3, 3 + MSG.length), Buffer.from(CTX));
  assert.deepEqual(await openBox(k, box, CTX), MSG);
  assert.deepEqual(await openBox(k, box, Buffer.from(CTX)), MSG);
});

test('the secret must be a non-zero scalar', async () => {
  const [k, K] = keypair();
  const box = await seal(K, MSG, CTX);
  const raw = fromHex(k.toString(16).padStart(64, '0'));
  for (const bad of [0n, N, N + k, -k, true, null, undefined, 1, 1.5, String(k), raw]) {
    await rejectsCrypto(() => openBox(bad, box, CTX));
    throwsCrypto(() => sharedPoint(bad, box));
  }
  assert.ok(sharedPoint(1n, box).equals(box.ephemeral));
  assert.ok(sharedPoint(N - 1n, box).equals(box.ephemeral.neg()));
});

test('sharedPoint rejects unusable boxes', async () => {
  const [k, K] = keypair();
  const box = await seal(K, MSG, CTX);
  for (const bad of [null, undefined, box.toObj(), new SealedBox(INFINITY, box.ciphertext, box.proof),
    new SealedBox(box.ephemeral.toBytes(), box.ciphertext, box.proof),
    { ephemeral: box.ephemeral, ciphertext: box.ciphertext, proof: box.proof }]) {
    throwsCrypto(() => sharedPoint(k, bad));
  }
});

test('open rejects bad box and context types', async () => {
  const [k, K] = keypair();
  const box = await seal(K, MSG, CTX);
  for (const badBox of [null, undefined, box.toObj()]) {
    await rejectsCrypto(() => openBox(k, badBox, CTX));
    await rejectsCrypto(() => openWithSharedPoint(K, K, badBox, CTX));
  }
  for (const badContext of [null, undefined, 'ctx']) {
    await rejectsCrypto(() => openBox(k, box, badContext));
    await rejectsCrypto(() => openWithSharedPoint(K, sharedPoint(k, box), box, badContext));
  }
  for (const badRecipient of [null, INFINITY, K.toBytes()]) {
    await rejectsCrypto(() => openWithSharedPoint(badRecipient, sharedPoint(k, box), box, CTX));
  }
});

// -- size limits -------------------------------------------------------------------

test('plaintext size limit', async () => {
  const [k, K] = keypair();
  const biggest = randomBytes(MAX_PLAINTEXT_BYTES);
  const box = await seal(K, biggest, CTX);
  assert.equal(box.ciphertext.length, MAX_PLAINTEXT_BYTES + 16);
  assert.equal(verifyBox(K, box, CTX), true);
  assert.deepEqual(await openBox(k, box, CTX), biggest);
  assert.ok(SealedBox.fromObj(box.toObj()).equals(box));
  await rejectsCrypto(() => seal(K, concatBytes(biggest, Uint8Array.of(0)), CTX));
});

test('fromObj enforces ciphertext size limits', async () => {
  const [, K] = keypair();
  const box = await seal(K, new Uint8Array(32), CTX);
  const obj = box.toObj();
  assert.ok(SealedBox.fromObj(obj, 48).equals(box));
  throwsCrypto(() => SealedBox.fromObj(obj, 47));
  throwsCrypto(() => SealedBox.fromObj(obj, 16));
  throwsCrypto(() => SealedBox.fromObj({ ...obj, ct: '00'.repeat(MAX_PLAINTEXT_BYTES + 17) }));
  const largest = SealedBox.fromObj({ ...obj, ct: '00'.repeat(MAX_PLAINTEXT_BYTES + 16) });
  assert.equal(largest.ciphertext.length, MAX_PLAINTEXT_BYTES + 16);
  for (const badLimit of [0, 15, -1, MAX_PLAINTEXT_BYTES + 17, true, null, 48.5, '48', 48n, NaN, Infinity]) {
    throwsCrypto(() => SealedBox.fromObj(obj, badLimit));
  }
  assert.ok(SealedBox.fromObj(obj, undefined).equals(box)); // undefined means the default limit
});

// -- encoding ----------------------------------------------------------------------

test('encode and decode round trip', async () => {
  const [k, K] = keypair();
  const box = await seal(K, MSG, CTX);
  const obj = box.toObj();
  assert.deepEqual(Object.keys(obj).sort(), ['ct', 'ephemeral', 'proof']);
  assert.deepEqual(Object.keys(obj.proof).sort(), ['c', 's']);
  assert.ok(obj.ct === toHex(box.ciphertext) && obj.ephemeral.length === 66);
  const decoded = SealedBox.fromObj(canonicalLoads(canonicalBytes(obj)));
  assert.ok(decoded.equals(box) && box.equals(decoded));
  assert.deepEqual(decoded.toObj(), obj);
  assert.equal(verifyBox(K, decoded, CTX), true);
  assert.deepEqual(await openBox(k, decoded, CTX), MSG);
});

test('fromObj is strict', async () => {
  const [, K] = keypair();
  const obj = (await seal(K, MSG, CTX)).toObj();
  const proof = obj.proof;
  const without = (key) => Object.fromEntries(Object.entries(obj).filter(([name]) => name !== key));
  const badObjects = [
    null, undefined, [], 'box', 5, {}, new Map(Object.entries(obj)),
    without('ct'), without('ephemeral'), without('proof'),
    { ...obj, extra: 1 },
    { ...obj, ct: obj.ct.toUpperCase() },
    { ...obj, ct: obj.ct.slice(0, -1) }, // odd number of hex digits
    { ...obj, ct: obj.ct.slice(0, -2) + 'zz' },
    { ...obj, ct: '00'.repeat(15) }, // shorter than the authentication tag
    { ...obj, ct: '' },
    { ...obj, ct: fromHex(obj.ct) },
    { ...obj, ct: 5 },
    { ...obj, ct: null },
    { ...obj, ct: undefined },
    { ...obj, ct: [obj.ct] },
    { ...obj, ephemeral: obj.ephemeral.toUpperCase() },
    { ...obj, ephemeral: obj.ephemeral.slice(0, -2) },
    { ...obj, ephemeral: obj.ephemeral + '00' },
    { ...obj, ephemeral: '04' + obj.ephemeral.slice(2) },
    { ...obj, ephemeral: '00'.repeat(33) },
    { ...obj, ephemeral: '02' + 'ff'.repeat(32) }, // x coordinate not below the field prime
    { ...obj, ephemeral: fromHex(obj.ephemeral) },
    { ...obj, ephemeral: null },
    { ...obj, proof: null },
    { ...obj, proof: undefined },
    { ...obj, proof: [proof.c, proof.s] },
    { ...obj, proof: { c: proof.c } },
    { ...obj, proof: { ...proof, r: proof.s } },
    { ...obj, proof: { c: proof.c.toUpperCase().replace(/[0-9]/g, 'A'), s: proof.s } },
    { ...obj, proof: { c: 'ff'.repeat(32), s: proof.s } }, // not below the group order
    { ...obj, proof: { c: proof.c, s: proof.s.slice(2) } },
    { ...obj, proof: { c: 1, s: proof.s } },
    { ...obj, proof: { c: true, s: proof.s } },
  ];
  badObjects.forEach((bad, number) => {
    assert.throws(() => SealedBox.fromObj(bad), (error) => {
      assert.ok(error instanceof CryptoError, `bad object number ${number}: ${error?.name}: ${error?.message}`);
      return true;
    });
  });
  throwsCrypto(() => SealedBox.fromObj({ ...obj, ephemeral: '02' + 'ff'.repeat(32) }), InvalidPoint);
  assert.deepEqual(SealedBox.fromObj(obj).toObj(), obj);
});

test('decoding does not imply validity', async () => {
  // fromObj only checks the shape; a decodable box with a made-up proof must still fail verifyBox.
  const [k, K] = keypair();
  const obj = (await seal(K, MSG, CTX)).toObj();
  obj.proof = { c: '00'.repeat(32), s: '00'.repeat(32) };
  await assertRejected(k, K, SealedBox.fromObj(obj));
});

test('toObj refuses a box that has no encoding', async () => {
  const [, K] = keypair();
  const box = await seal(K, MSG, CTX);
  throwsCrypto(() => new SealedBox(INFINITY, box.ciphertext, box.proof).toObj());
  throwsCrypto(() => new SealedBox(box.ephemeral, box.ciphertext, new SigmaProof(N, 1n)).toObj());
  throwsCrypto(() => new SealedBox(box.ephemeral, toHex(box.ciphertext), box.proof).toObj());
  throwsCrypto(() => new SealedBox(box.ephemeral, box.ciphertext, box.proof.toDict()).toObj());
  throwsCrypto(() => new SealedBox(box.ephemeral.toHex(), box.ciphertext, box.proof).toObj());
});

/** Reproducible test-only junk generator: SHA-256 in counter mode. */
function testRandom(seed) {
  let counter = 0;
  const next = () => {
    const digest = sha256(concatBytes(u(seed), be32(counter++)));
    return new DataView(digest.buffer).getUint32(0) / 2 ** 32;
  };
  return {
    random: next,
    below: (n) => Math.floor(next() * n),
    choice: (items) => items[Math.floor(next() * items.length)],
  };
}

test('fuzzed objects only ever throw CryptoError and never verify', async () => {
  const [k, K] = keypair();
  const good = (await seal(K, MSG, CTX)).toObj();
  const other = (await seal(K, u('other'), CTX)).toObj();
  const rng = testRandom('kem-fuzz-20240607');
  const junk = [null, undefined, true, false, 0, 1, -1, 2 ** 53, 2n ** 300n, 1.5, '', '0', '00', 'zz', '00'.repeat(16),
    '00'.repeat(33), '02' + '00'.repeat(32), 'ff'.repeat(32), 'FF'.repeat(16), new Uint8Array(0), new Uint8Array(33),
    [], [1], {}, { c: '00'.repeat(32) }, { c: '00'.repeat(32), s: '00'.repeat(32) }, good.ct, other.ct,
    good.ephemeral, other.ephemeral, good.proof, other.proof, good.proof.c, good.ct.slice(0, -2), good.ct + '00',
    good.ephemeral.slice(0, -2) + '00'];
  let decoded = 0;
  for (let round = 0; round < 600; round++) {
    const obj = { ...good };
    const names = Object.keys(obj).sort();
    const changes = 1 + rng.below(3);
    for (let i = 0; i < changes; i++) obj[rng.choice(names)] = rng.choice(junk);
    if (rng.random() < 0.1) obj[rng.choice(['x', 'CT', 'proof ', ''])] = rng.choice(junk);
    if (rng.random() < 0.1) delete obj[rng.choice(Object.keys(obj).sort())];
    let box;
    try {
      box = SealedBox.fromObj(obj);
    } catch (error) {
      assert.ok(error instanceof CryptoError, `round ${round}: ${error?.name}: ${error?.message}`);
      continue;
    }
    decoded += 1;
    if (box.equals(SealedBox.fromObj(good))) continue;
    assert.equal(verifyBox(K, box, CTX), false, `round ${round}`);
    await rejectsCrypto(() => openBox(k, box, CTX));
  }
  // The fuzzer does reach verifyBox with well-formed but wrong boxes.
  assert.ok(decoded > 20, `only ${decoded} decoded`);
});

// -- hedged ephemeral scalar -------------------------------------------------------

test('a repeating generator does not reuse a key for two messages', async () => {
  // The AES-GCM nonce is fixed, so two different messages must never share an ephemeral scalar.
  const [k, K] = keypair();
  const other = u('another context');
  const frozen = (fn) => withRandom(stuck(0x01), fn);
  const a = await frozen(() => seal(K, u('ranking A'), CTX));
  const b = await frozen(() => seal(K, u('ranking B'), CTX));
  const c = await frozen(() => seal(K, u('ranking A'), other));
  const again = await frozen(() => seal(K, u('ranking A'), CTX));
  assert.ok(again.equals(a)); // the generator really is stuck
  assert.equal(new Set([a, b, c].map((box) => box.ephemeral.toHex())).size, 3);
  const rawOutput = BigInt('0x' + '01'.repeat(32));
  assert.ok(!a.ephemeral.equals(G.mul(rawOutput))); // not the raw generator output either
  const [, K2] = keypair();
  const d = await frozen(() => seal(K2, u('ranking A'), CTX));
  assert.ok(!d.ephemeral.equals(a.ephemeral)); // nor the same scalar for two recipients
  assert.deepEqual(await openBox(k, a, CTX), u('ranking A'));
  assert.deepEqual(await openBox(k, b, CTX), u('ranking B'));
  assert.deepEqual(await openBox(k, c, other), u('ranking A'));
  assert.ok(!(await seal(K, u('ranking A'), CTX)).equals(a)); // the real generator is back
});

// -- padding -----------------------------------------------------------------------

test('pad round trip', () => {
  for (const [length, size] of [[0, 2], [0, 64], [1, 3], [5, 64], [62, 64], [300, 1024], [65534, 65536]]) {
    const data = randomBytes(length);
    const padded = pad(data, size);
    assert.equal(padded.length, size);
    assert.deepEqual(padded.subarray(0, 2), Uint8Array.of(length >> 8, length & 0xff));
    assert.deepEqual(padded.subarray(2, 2 + length), data);
    assert.ok(padded.subarray(2 + length).every((byte) => byte === 0));
    assert.deepEqual(unpad(padded), data);
    assert.deepEqual(unpad(Buffer.from(padded)), data);
    assert.deepEqual(pad(Buffer.from(data), size), padded);
  }
});

test('pad: exact layout', () => {
  assert.deepEqual(pad(new Uint8Array(0), 2), Uint8Array.of(0, 0));
  assert.deepEqual(pad(u('ab'), 6), Uint8Array.of(0, 2, 0x61, 0x62, 0, 0));
  assert.deepEqual(pad(Uint8Array.of(0, 0), 5), Uint8Array.of(0, 2, 0, 0, 0)); // data that looks like padding survives
  assert.deepEqual(unpad(Uint8Array.of(0, 2, 0, 0, 0)), Uint8Array.of(0, 0));
  assert.deepEqual(unpad(Uint8Array.of(0, 0)), new Uint8Array(0));
  assert.deepEqual(pad(new Uint8Array(258).fill(9), 300).subarray(0, 3), Uint8Array.of(1, 2, 9));
});

test('pad rejects bad arguments', () => {
  for (const [data, size] of [[u('abc'), 4], [u('a'), 2], [new Uint8Array(65535), 65536], [new Uint8Array(63), 64]]) {
    throwsCrypto(() => pad(data, size));
  }
  for (const size of [1, 0, -1, MAX_PLAINTEXT_BYTES + 1, 2 ** 40, true, null, undefined, 64.5, '64', 64n, NaN]) {
    throwsCrypto(() => pad(new Uint8Array(0), size));
  }
  for (const data of [null, undefined, 'text', 5, [1], new ArrayBuffer(4)]) throwsCrypto(() => pad(data, 64));
});

test('unpad is strict', () => {
  const good = pad(u('ranking'), 32);
  assert.deepEqual(unpad(good), u('ranking'));
  for (let position = 9; position < 32; position++) { // any non-zero padding byte
    const bad = Uint8Array.from(good);
    bad[position] = 1;
    throwsCrypto(() => unpad(bad));
  }
  const badInputs = [
    new Uint8Array(0), Uint8Array.of(0), // too short for the length prefix
    Uint8Array.of(0, 1), // prefix says one byte, none present
    concatBytes(Uint8Array.of(0, 0x1f), new Uint8Array(30)), // prefix one longer than the room
    concatBytes(Uint8Array.of(0xff, 0xff), new Uint8Array(30)),
    concatBytes(Uint8Array.of(0, 7), u('ranking'), new Uint8Array(22), Uint8Array.of(0x80)), // non-zero last byte
    new Uint8Array(MAX_PLAINTEXT_BYTES + 1), // larger than anything pad() produces
  ];
  for (const bad of badInputs) throwsCrypto(() => unpad(bad));
  for (const bad of [null, undefined, '0000', 5, [0, 0], new ArrayBuffer(4)]) throwsCrypto(() => unpad(bad));
  const full = concatBytes(Uint8Array.of(0, 0x1e), new Uint8Array(30));
  assert.deepEqual(unpad(full), new Uint8Array(30)); // exactly full is fine
});

test('unpad accepts exactly one encoding per message', () => {
  // Truncating or extending valid padding changes the size, never silently the message.
  const padded = pad(u('abc'), 16);
  assert.deepEqual(unpad(padded.subarray(0, 15)), u('abc')); // valid padding of another size: callers fix the size
  assert.deepEqual(pad(unpad(padded), 16), padded);
  assert.deepEqual(pad(unpad(padded.subarray(0, 15)), 15), padded.subarray(0, 15));
});

test('padded ballots have ciphertexts of equal length', async () => {
  const [k, K] = keypair();
  const short = u('1');
  const long = u('7,3,9,1,4,2,8,5,6,10');
  const a = await seal(K, pad(short, 64), CTX);
  const b = await seal(K, pad(long, 64), CTX);
  assert.ok(a.ciphertext.length === 80 && b.ciphertext.length === 80);
  assert.equal(canonicalBytes(a.toObj()).length, canonicalBytes(b.toObj()).length);
  assert.deepEqual(unpad(await openBox(k, a, CTX)), short);
  assert.deepEqual(unpad(await openBox(k, b, CTX)), long);
  assert.ok(SealedBox.fromObj(a.toObj(), 80).equals(a));
});
