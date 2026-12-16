// Schnorr and Chaum-Pedersen proofs: a port of tests/unit/test_sigma.py plus
// an independent textbook check of the transcript and the nonce hedging.

import assert from 'node:assert/strict';
import test from 'node:test';

import { taggedHash } from '../js/medivote/codec.mjs';
import { G, INFINITY, N, baseMul, hashToPoint, randomScalar, scalarInv, scalarToHex } from '../js/medivote/group.mjs';
import { concatBytes, sha512 } from '../js/medivote/hash.mjs';
import {
  SigmaProof,
  challenge,
  deriveNonce,
  dleqProve,
  dleqVerify,
  schnorrProve,
  schnorrVerify,
} from '../js/medivote/sigma.mjs';
import { stuck, throwsCrypto, toHex, u, withRandom } from './helpers.mjs';

const H = hashToPoint('test/sigma');
const CTX = u('ctx');

/** The challenge written out from the specification, without the library's helpers. */
function specChallenge(tag, ...parts) {
  const seed = taggedHash('medivote/h2s/medivote/challenge/' + tag, ...parts);
  return BigInt('0x' + toHex(sha512(concatBytes(u('medivote/h2s/expand'), seed)))) % N;
}

test('schnorr accepts the honest proof and rejects everything else', () => {
  const x = randomScalar();
  const y = G.mul(x);
  const proof = schnorrProve(x, CTX);
  assert.equal(schnorrVerify(y, proof, CTX), true);
  assert.equal(schnorrVerify(y, proof, u('other')), false);
  assert.equal(schnorrVerify(y, proof, new Uint8Array(0)), false);
  assert.equal(schnorrVerify(G.mul(randomScalar()), proof, CTX), false);
  assert.equal(schnorrVerify(y, new SigmaProof(proof.c, (proof.s + 1n) % N), CTX), false);
  assert.equal(schnorrVerify(y, new SigmaProof((proof.c + 1n) % N, proof.s), CTX), false);
  assert.equal(schnorrVerify(y, proof, CTX, H), false);
  assert.equal(schnorrVerify(INFINITY, proof, CTX), false);
  assert.equal(schnorrVerify(y, proof, CTX, INFINITY), false);
  assert.equal(schnorrVerify(y, new SigmaProof(proof.c + N, proof.s), CTX), false);
  assert.equal(schnorrVerify(y, new SigmaProof(proof.c, proof.s + N), CTX), false);
  assert.equal(schnorrVerify(y, new SigmaProof(proof.c, -1n), CTX), false);
  assert.equal(schnorrVerify(y, new SigmaProof(-1n, proof.s), CTX), false);
  assert.equal(schnorrVerify(y, new SigmaProof(proof.s, proof.c), CTX), false);
  assert.equal(schnorrVerify(y.neg(), proof, CTX), false);
});

test('schnorr: the transcript is exactly base, public key, commitment, context', () => {
  const x = randomScalar();
  for (const base of [G, H]) {
    const y = base.mul(x);
    const proof = schnorrProve(x, CTX, base);
    const r = base.mul(proof.s).sub(y.mul(proof.c));
    assert.equal(proof.c, specChallenge('schnorr', base.toBytes(), y.toBytes(), r.toBytes(), CTX));
    assert.equal(proof.c, challenge('schnorr', base.toBytes(), y.toBytes(), r.toBytes(), CTX));
    assert.equal(schnorrVerify(y, proof, CTX, base), true);
  }
});

test('schnorr with another base', () => {
  const x = randomScalar();
  const proof = schnorrProve(x, u('c'), H);
  assert.equal(schnorrVerify(H.mul(x), proof, u('c'), H), true);
  assert.equal(schnorrVerify(G.mul(x), proof, u('c')), false);
});

test('proofs are randomised, and a witness is reduced like in Python', () => {
  const x = randomScalar();
  assert.ok(!schnorrProve(x, u('c')).equals(schnorrProve(x, u('c'))));
  assert.ok(!dleqProve(x, G, H, u('c')).equals(dleqProve(x, G, H, u('c'))));
  assert.equal(schnorrVerify(G.mul(x), schnorrProve(x + N, CTX), CTX), true);
  assert.equal(schnorrVerify(G.mul(x), schnorrProve(x - N, CTX), CTX), true);
});

test('prove rejects a bad witness or base', () => {
  for (const bad of [0n, N, 2n * N, 5, 1.5, '5', true, null, undefined]) {
    throwsCrypto(() => schnorrProve(bad, u('c')));
    throwsCrypto(() => dleqProve(bad, G, H, u('c')));
  }
  throwsCrypto(() => schnorrProve(5n, u('c'), INFINITY));
  throwsCrypto(() => schnorrProve(5n, u('c'), null));
  throwsCrypto(() => schnorrProve(5n, u('c'), { x: G.x, y: G.y }));
  throwsCrypto(() => dleqProve(5n, G, INFINITY, u('c')));
  throwsCrypto(() => dleqProve(5n, INFINITY, H, u('c')));
  throwsCrypto(() => dleqProve(5n, G, G.toBytes(), u('c')));
  // Changed by the review: these asserted EncodingError (the hash function's
  // complaint, three calls down).  The Python provers raise CryptoError
  // ("context must be bytes") and the JavaScript ones now do the same.
  throwsCrypto(() => schnorrProve(5n, 'not bytes'));
  throwsCrypto(() => dleqProve(5n, G, H, 'not bytes'));
});

test('dleq accepts the honest proof and rejects everything else', () => {
  const x = randomScalar();
  const y1 = G.mul(x);
  const y2 = H.mul(x);
  const proof = dleqProve(x, G, H, CTX);
  assert.equal(dleqVerify(G, y1, H, y2, proof, CTX), true);
  assert.equal(dleqVerify(G, y1, H, y2, proof, u('ctx2')), false);
  assert.equal(dleqVerify(G, y1, H, H.mul(x + 1n), proof, CTX), false);
  assert.equal(dleqVerify(G, G.mul(x + 1n), H, y2, proof, CTX), false);
  assert.equal(dleqVerify(H, y1, G, y2, proof, CTX), false);
  assert.equal(dleqVerify(H, y2, G, y1, proof, CTX), false); // the statement is ordered
  assert.equal(dleqVerify(G, y1, H, y2, new SigmaProof(proof.c, (proof.s + 1n) % N), CTX), false);
  assert.equal(dleqVerify(G, y1, H, y2, new SigmaProof((proof.c + 1n) % N, proof.s), CTX), false);
  assert.equal(dleqVerify(G, y1, H, y2, new SigmaProof(proof.c + N, proof.s), CTX), false);
  assert.equal(dleqVerify(G, y1, H, y2, new SigmaProof(proof.c, proof.s - N), CTX), false);
  for (const position of [0, 1, 2, 3]) {
    const points = [G, y1, H, y2];
    points[position] = INFINITY;
    assert.equal(dleqVerify(...points, proof, CTX), false);
    points[position] = null;
    assert.equal(dleqVerify(...points, proof, CTX), false);
  }
  const r1 = G.mul(proof.s).sub(y1.mul(proof.c));
  const r2 = H.mul(proof.s).sub(y2.mul(proof.c));
  assert.equal(proof.c, specChallenge('dleq', G.toBytes(), y1.toBytes(), H.toBytes(), y2.toBytes(),
    r1.toBytes(), r2.toBytes(), CTX));
});

test('dleq cannot prove unequal logs, and a schnorr proof is not a dleq proof', () => {
  const x = randomScalar();
  const z = randomScalar();
  const proof = dleqProve(x, G, H, CTX);
  assert.equal(dleqVerify(G, G.mul(x), H, H.mul(z), proof, CTX), false);
  assert.equal(dleqVerify(G, G.mul(x), G, G.mul(x), schnorrProve(x, CTX), CTX), false);
  assert.equal(schnorrVerify(G.mul(x), proof, CTX), false);
});

test('a commitment at infinity is rejected, not encoded', () => {
  const x = randomScalar();
  const y = G.mul(x);
  // s = c * x makes the recomputed commitment the identity
  for (const c of [0n, 1n, randomScalar()]) {
    const forged = new SigmaProof(c, (c * x) % N);
    assert.equal(schnorrVerify(y, forged, CTX), false);
    assert.equal(dleqVerify(G, y, H, H.mul(x), forged, CTX), false);
  }
  // only the second commitment at infinity
  const z = randomScalar();
  const c = randomScalar();
  assert.equal(dleqVerify(G, G.mul(z), H, H.mul(x), new SigmaProof(c, (c * x) % N), CTX), false);
  assert.equal(dleqVerify(G, G.mul(x), H, H.mul(z), new SigmaProof(c, (c * x) % N), CTX), false);
});

test('only BigInt values in range are scalars in a proof', () => {
  const x = randomScalar();
  const y = baseMul(x);
  const proof = schnorrProve(x, CTX);
  assert.equal(schnorrVerify(y, proof, CTX), true);
  for (const bad of [true, false, 1, 0, 1.5, NaN, '1', scalarToHex(proof.s), null, undefined, [proof.s]]) {
    assert.equal(schnorrVerify(y, new SigmaProof(proof.c, bad), CTX), false);
    assert.equal(schnorrVerify(y, new SigmaProof(bad, proof.s), CTX), false);
    assert.equal(dleqVerify(G, y, H, H.mul(x), new SigmaProof(proof.c, bad), CTX), false);
  }
  for (const notAProof of [null, undefined, {}, { c: proof.c, s: proof.s }, proof.toDict(), [proof.c, proof.s]]) {
    assert.equal(schnorrVerify(y, notAProof, CTX), false);
    assert.equal(dleqVerify(G, y, H, H.mul(x), notAProof, CTX), false);
  }
  for (const notAPoint of [null, undefined, y.toBytes(), y.toHex(), { x: y.x, y: y.y }]) {
    assert.equal(schnorrVerify(notAPoint, proof, CTX), false);
    // an undefined base is JavaScript's way of asking for the default, G
    if (notAPoint !== undefined) assert.equal(schnorrVerify(y, proof, CTX, notAPoint), false);
  }
  assert.equal(schnorrVerify(y, proof, CTX, undefined), true);
});

test('serialisation round trip and strictness', () => {
  const proof = schnorrProve(randomScalar(), u('c'));
  const wire = proof.toDict();
  assert.deepEqual(Object.keys(wire).sort(), ['c', 's']);
  assert.match(wire.c, /^[0-9a-f]{64}$/);
  assert.ok(SigmaProof.fromDict(wire).equals(proof));
  assert.ok(SigmaProof.fromDict(JSON.parse(JSON.stringify(wire))).equals(proof));
  const zero = '00'.repeat(32);
  assert.ok(SigmaProof.fromDict({ c: zero, s: zero }).equals(new SigmaProof(0n, 0n)));
  const bad = [
    null, undefined, {}, { c: '00' }, { c: wire.c }, { s: wire.s }, { ...wire, x: '1' },
    { c: wire.c.toUpperCase().replace(/[0-9]/g, 'A'), s: wire.s }, { c: 'ff'.repeat(32), s: wire.s },
    { c: wire.c, s: scalarToHex(N - 1n).slice(0, 62) + '41' }, { c: wire.c, s: wire.s.slice(2) },
    { c: wire.c, s: wire.s + '00' }, { c: proof.c, s: proof.s }, { c: 1, s: 2 }, { c: wire.c, s: null },
    [wire.c, wire.s], 'proof', 5, { c: wire.c, S: wire.s }, { c: [wire.c], s: wire.s },
  ];
  for (const value of bad) throwsCrypto(() => SigmaProof.fromDict(value));
  for (const [c, s] of [[N, 1n], [1n, N], [-1n, 1n], [1n, -1n], [1, 2n], ['1', 1n], [undefined, 1n]]) {
    throwsCrypto(() => new SigmaProof(c, s).toDict());
  }
  assert.ok(Object.isFrozen(proof));
  assert.ok(!proof.equals(wire) && !proof.equals(null) && !proof.equals(new SigmaProof(proof.c, proof.s + 1n)));
});

test('nonces are hedged: the secret, the statement and fresh randomness all feed in', () => {
  const x = randomScalar();
  const a = u('a');
  for (let i = 0; i < 50; i++) {
    const k = deriveNonce(x, 't', a);
    assert.ok(typeof k === 'bigint' && k >= 1n && k < N);
  }
  assert.notEqual(deriveNonce(x, 't', a), deriveNonce(x, 't', a)); // fresh randomness
  // With the generator stuck, the nonce is a deterministic function of secret and statement:
  const frozen = (fn) => withRandom(stuck(0x42), fn);
  const k = frozen(() => deriveNonce(x, 't', a));
  assert.equal(k, frozen(() => deriveNonce(x, 't', a)));
  assert.notEqual(k, frozen(() => deriveNonce(x + 1n, 't', a))); // the secret
  assert.notEqual(k, frozen(() => deriveNonce(x, 'u', a))); // the proof system
  assert.notEqual(k, frozen(() => deriveNonce(x, 't', u('b')))); // the statement
  assert.notEqual(k, frozen(() => deriveNonce(x, 't', a, new Uint8Array(0))));
  assert.notEqual(k, withRandom(stuck(0x43), () => deriveNonce(x, 't', a))); // the randomness
  assert.equal(k, frozen(() => deriveNonce(x + N, 't', a))); // reduced first, like Python
  assert.equal(k, specNonce(x, new Uint8Array(32).fill(0x42), 't', a));
  for (const bad of [5, '5', null, undefined, 1.5]) throwsCrypto(() => deriveNonce(bad, 't', a));
});

/** The nonce written out from the specification. */
function specNonce(secret, random, tag, ...parts) {
  const secretBytes = Uint8Array.from(secret.toString(16).padStart(64, '0').match(/../g), (h) => parseInt(h, 16));
  const seed = taggedHash('medivote/h2s/medivote/nonce/' + tag, secretBytes, random, ...parts);
  return BigInt('0x' + toHex(sha512(concatBytes(u('medivote/h2s/expand'), seed)))) % N;
}

test('a stuck generator does not repeat a nonce across statements or leak the key', () => {
  const x = randomScalar();
  const [p1, p2] = withRandom(stuck(0x00), () => [schnorrProve(x, u('one')), schnorrProve(x, u('two'))]);
  assert.equal(schnorrVerify(G.mul(x), p1, u('one')), true);
  assert.equal(schnorrVerify(G.mul(x), p2, u('two')), true);
  // Equal nonces would give x = (s1 - s2) / (c1 - c2).  They are not equal, so this is not x:
  const candidate = ((((p1.s - p2.s) * scalarInv(p1.c - p2.c)) % N) + N) % N;
  assert.notEqual(candidate, x);
  const r1 = G.mul(p1.s).sub(G.mul(x).mul(p1.c));
  const r2 = G.mul(p2.s).sub(G.mul(x).mul(p2.c));
  assert.ok(!r1.equals(r2));
  // The same statement under a stuck generator repeats the whole proof, which reveals nothing new.
  const [q1, q2] = withRandom(stuck(0x00), () => [schnorrProve(x, CTX), schnorrProve(x, CTX)]);
  assert.ok(q1.equals(q2));
});
