// Every vector in tests/vectors/crypto_v1.json, checked with the JavaScript
// code: the deterministic values must come out byte for byte the same, the
// proofs, signatures, ciphertexts and sealed boxes the Python node made must
// verify and open here, and tampered ones must fail.
//
// The file is written by tools/gen_vectors.py.  Set MEDIVOTE_VECTORS to check
// another file (tests/interop/test_js_interop.py does, with a fresh one).

import assert from 'node:assert/strict';
import { createHmac } from 'node:crypto';
import test from 'node:test';

import { SetMembershipProof, verifyInSet } from '../js/medivote/bitproof.mjs';
import { canonicalBytes, canonicalLoads, hashObj, taggedHash } from '../js/medivote/codec.mjs';
import { Ciphertext, decrypt, decryptPoint, encrypt } from '../js/medivote/elgamal.mjs';
import { CryptoError, EncodingError, InvalidPoint, InvalidProof } from '../js/medivote/errors.mjs';
import {
  G,
  INFINITY,
  N,
  P,
  Point,
  baseMul,
  hashToPoint,
  hashToScalar,
  multiMul,
  scalarFromHex,
  scalarToHex,
} from '../js/medivote/group.mjs';
import { SealedBox, openBox, openWithSharedPoint, pad, sharedPoint, unpad, verifyBox } from '../js/medivote/kem.mjs';
import { RingSignature, keyImage, linkBase, ringDigest, sign, verify } from '../js/medivote/ring.mjs';
import { SigmaProof, challenge, dleqVerify, schnorrProve, schnorrVerify } from '../js/medivote/sigma.mjs';
import { fromHex, loadVectors, rejectsCrypto, replaceAt, throwsCrypto, toHex, u, vectorsPath } from './helpers.mjs';

const vectors = loadVectors();
const det = vectors.deterministic;
const made = vectors.proofs;

const point = (hex) => Point.fromHex(hex);
const pointOrInfinity = (hex) => (hex === null ? INFINITY : Point.fromHex(hex));
const bytesOf = (hexes) => hexes.map((hex) => fromHex(hex));
const bump = (scalar) => (scalar + 1n) % N;
const flipFirst = (bytes) => {
  const out = Uint8Array.from(bytes);
  out[0] ^= 1;
  return out;
};
const samePoint = (actual, expected, what) => assert.ok(actual.equals(expected), `${what}: ${actual} != ${expected}`);

test('the file is a version 1 vectors file and every section is checked here', () => {
  assert.equal(vectors.format, 'medivote-crypto-vectors', vectorsPath());
  assert.equal(vectors.version, 1);
  // A section added to the generator must get a check in this file.
  assert.deepEqual(Object.keys(det).sort(), ['codec', 'elgamal', 'group', 'hash', 'kem', 'ring']);
  assert.deepEqual(Object.keys(det.codec).sort(), ['canonical', 'non_canonical_hex', 'unencodable']);
  assert.deepEqual(Object.keys(det.hash).sort(), ['challenge', 'hash_obj', 'hash_to_point', 'hash_to_scalar',
    'tagged_hash']);
  assert.deepEqual(Object.keys(det.group).sort(), ['add', 'base_mul', 'field', 'generator', 'invalid_points',
    'invalid_scalars', 'mul', 'multi_mul', 'neg', 'order', 'valid_scalars']);
  assert.deepEqual(Object.keys(det.ring).sort(), ['key_image', 'link_base', 'ring_digest']);
  assert.deepEqual(Object.keys(det.elgamal).sort(), ['encrypt']);
  assert.deepEqual(Object.keys(det.kem).sort(), ['key_schedule', 'pad', 'recipient_secret', 'unpad_rejects']);
  assert.deepEqual(Object.keys(made).sort(), ['dleq', 'elgamal', 'ring', 'schnorr', 'sealed_box', 'set_membership']);
  for (const section of [det.codec, det.hash, det.group, det.ring, det.elgamal, det.kem, made]) {
    for (const [name, value] of Object.entries(section)) {
      if (Array.isArray(value)) assert.ok(value.length > 0, `${name} is empty`);
    }
  }
});

// -- deterministic: codec ------------------------------------------------------------

test('codec: canonical encodings are byte for byte the same', () => {
  for (const { value, hex } of det.codec.canonical) {
    assert.equal(toHex(canonicalBytes(value)), hex, `encoding of ${JSON.stringify(value)?.slice(0, 80)}`);
    const decoded = canonicalLoads(fromHex(hex));
    assert.deepEqual(decoded, value);
    assert.equal(toHex(canonicalBytes(decoded)), hex);
  }
});

test('codec: values without a canonical encoding are refused', () => {
  det.codec.unencodable.forEach((value, number) => {
    assert.throws(() => canonicalBytes(value), EncodingError, `unencodable value number ${number}`);
  });
});

test('codec: non-canonical bytes are refused', () => {
  det.codec.non_canonical_hex.forEach((hex, number) => {
    const what = `non-canonical input number ${number}: ${hex.slice(0, 60)}`;
    assert.throws(() => canonicalLoads(fromHex(hex)), EncodingError, what);
  });
});

// -- deterministic: hashes -----------------------------------------------------------

test('hash: tagged hashes, object hashes, hash to scalar, hash to point, challenges', () => {
  for (const { tag, parts, digest } of det.hash.tagged_hash) {
    assert.equal(toHex(taggedHash(tag, ...bytesOf(parts))), digest, `tagged hash ${tag}`);
  }
  for (const { tag, value, digest } of det.hash.hash_obj) {
    assert.equal(toHex(hashObj(tag, value)), digest, `object hash of ${JSON.stringify(value)}`);
  }
  for (const { tag, parts, scalar } of det.hash.hash_to_scalar) {
    assert.equal(scalarToHex(hashToScalar(tag, ...bytesOf(parts))), scalar, `hash to scalar ${tag}`);
  }
  for (const { tag, parts, point: expected } of det.hash.hash_to_point) {
    assert.equal(hashToPoint(tag, ...bytesOf(parts)).toHex(), expected, `hash to point ${tag}`);
  }
  for (const { tag, parts, scalar } of det.hash.challenge) {
    assert.equal(scalarToHex(challenge(tag, ...bytesOf(parts))), scalar, `challenge ${tag}`);
  }
});

// -- deterministic: group ------------------------------------------------------------

test('group: constants, multiplication, addition, negation, multi-scalar multiplication', () => {
  const group = det.group;
  assert.equal(G.toHex(), group.generator);
  assert.equal(N.toString(16).padStart(64, '0'), group.order);
  assert.equal(P.toString(16).padStart(64, '0'), group.field);
  for (const { k, point: expected } of group.base_mul) {
    assert.equal(baseMul(scalarFromHex(k)).toHex(), expected, `base multiplication by ${k}`);
    assert.equal(G.mul(scalarFromHex(k)).toHex(), expected);
  }
  for (const { k, base, point: expected } of group.mul) {
    assert.equal(point(base).mul(scalarFromHex(k)).toHex(), expected, `${k} * ${base}`);
  }
  for (const { a, b, sum } of group.add) {
    samePoint(point(a).add(point(b)), pointOrInfinity(sum), `${a} + ${b}`);
    samePoint(point(b).add(point(a)), pointOrInfinity(sum), `${b} + ${a}`);
  }
  for (const { a, neg } of group.neg) {
    assert.equal(point(a).neg().toHex(), neg);
    samePoint(point(a).sub(point(a)), INFINITY, 'a - a');
  }
  for (const { pairs, point: expected } of group.multi_mul) {
    const decoded = pairs.map(([k, base]) => [scalarFromHex(k, true), point(base)]);
    samePoint(multiMul(decoded), pointOrInfinity(expected), `multiMul of ${pairs.length} pairs`);
  }
});

test('group: invalid points and scalars are refused, valid scalars round trip', () => {
  for (const text of det.group.invalid_points) throwsCrypto(() => Point.fromHex(text), InvalidPoint);
  for (const text of det.group.invalid_scalars) {
    throwsCrypto(() => scalarFromHex(text, true));
    throwsCrypto(() => scalarFromHex(text));
  }
  for (const text of det.group.valid_scalars) assert.equal(scalarToHex(scalarFromHex(text)), text);
});

// -- deterministic: ring statements --------------------------------------------------

test('ring: link bases, key images and ring digests', () => {
  for (const { link_tag: tag, base } of det.ring.link_base) {
    assert.equal(linkBase(fromHex(tag)).toHex(), base, `link base for tag ${tag}`);
  }
  for (const { secret, public: publicKey, link_tag: tag, key_image: image } of det.ring.key_image) {
    const x = scalarFromHex(secret);
    assert.equal(baseMul(x).toHex(), publicKey);
    assert.equal(keyImage(x, fromHex(tag)).toHex(), image, `key image of ${publicKey}`);
  }
  for (const { ring, digest } of det.ring.ring_digest) {
    assert.equal(toHex(ringDigest(ring.map(point))), digest, `digest of a ring of ${ring.length}`);
  }
});

// -- deterministic: ElGamal ----------------------------------------------------------

test('elgamal: encryption with fixed randomness gives the same ciphertext', () => {
  for (const { key, message, randomness, used, ciphertext } of det.elgamal.encrypt) {
    const [ct, r] = encrypt(point(key), BigInt(message), BigInt(randomness));
    assert.deepEqual(ct.toObj(), ciphertext, `encrypt(${message})`);
    assert.equal(scalarToHex(r), used);
    assert.ok(Ciphertext.fromObj(ciphertext).equals(ct));
  }
});

// -- deterministic: sealed box key schedule and padding ------------------------------

/** HKDF-SHA256 (RFC 5869) for one block, written out independently of kem.mjs. */
function hkdf(ikm, salt, info) {
  const prk = createHmac('sha256', salt).update(ikm).digest();
  return new Uint8Array(createHmac('sha256', prk).update(info).update(Uint8Array.of(1)).digest());
}

test('kem: padding', () => {
  for (const { data, size, padded } of det.kem.pad) {
    assert.equal(toHex(pad(fromHex(data), size)), padded);
    assert.equal(toHex(unpad(fromHex(padded))), data);
  }
  for (const bad of det.kem.unpad_rejects) throwsCrypto(() => unpad(fromHex(bad)));
});

test('kem: the key schedule of a box with a fixed ephemeral scalar', async () => {
  const secret = scalarFromHex(det.kem.recipient_secret);
  for (const parts of det.kem.key_schedule) {
    const recipient = point(parts.recipient);
    samePoint(baseMul(secret), recipient, 'recipient key');
    const r = scalarFromHex(parts.ephemeral_secret);
    const context = fromHex(parts.context);
    const plaintext = fromHex(parts.plaintext);
    const ciphertext = fromHex(parts.ciphertext);
    const ephemeral = baseMul(r);
    const shared = recipient.mul(r);
    assert.equal(ephemeral.toHex(), parts.ephemeral);
    assert.equal(shared.toHex(), parts.shared);
    const salt = taggedHash('medivote/kem/salt', ephemeral.toBytes(), recipient.toBytes(), context);
    const aad = taggedHash('medivote/kem/aad', ephemeral.toBytes(), recipient.toBytes(), context);
    assert.equal(toHex(salt), parts.salt);
    assert.equal(toHex(aad), parts.aad);
    const key = hkdf(shared.toBytes(), salt, u('medivote/kem/key'));
    assert.equal(toHex(key), parts.key);
    // AES-256-GCM is deterministic for a fixed key and nonce: Web Crypto must give Python's bytes.
    const subtle = globalThis.crypto.subtle;
    const aes = await subtle.importKey('raw', key, 'AES-GCM', false, ['encrypt']);
    const gcm = { name: 'AES-GCM', iv: new Uint8Array(12), additionalData: aad, tagLength: 128 };
    const sealed = await subtle.encrypt(gcm, aes, plaintext);
    assert.equal(toHex(new Uint8Array(sealed)), parts.ciphertext);
    const pokContext = taggedHash('medivote/kem/pok', recipient.toBytes(), context, ciphertext);
    assert.equal(toHex(pokContext), parts.pok_context);
    // And kem.mjs itself derives the same key: it opens Python's ciphertext.
    const box = new SealedBox(ephemeral, ciphertext, schnorrProve(r, pokContext));
    assert.equal(verifyBox(recipient, box, context), true);
    samePoint(sharedPoint(secret, box), shared, 'shared point');
    assert.equal(toHex(await openBox(secret, box, context)), parts.plaintext);
    assert.equal(toHex(await openWithSharedPoint(recipient, shared, box, context)), parts.plaintext);
  }
});

// -- proofs made by the Python code --------------------------------------------------

test('schnorr proofs made in Python verify, tampered ones do not', () => {
  for (const item of made.schnorr) {
    const base = point(item.base);
    const publicKey = point(item.public);
    const context = fromHex(item.context);
    const proof = SigmaProof.fromDict(item.proof);
    assert.equal(schnorrVerify(publicKey, proof, context, base), true);
    assert.deepEqual(proof.toDict(), item.proof);
    assert.equal(schnorrVerify(publicKey, new SigmaProof(bump(proof.c), proof.s), context, base), false);
    assert.equal(schnorrVerify(publicKey, new SigmaProof(proof.c, bump(proof.s)), context, base), false);
    assert.equal(schnorrVerify(publicKey, proof, u('another context'), base), false);
    assert.equal(schnorrVerify(publicKey.add(G), proof, context, base), false);
    assert.equal(schnorrVerify(publicKey, proof, context, base.add(G)), false);
  }
});

test('dleq proofs made in Python verify, tampered ones do not', () => {
  for (const item of made.dleq) {
    const [b1, y1, b2, y2] = [item.b1, item.y1, item.b2, item.y2].map(point);
    const context = fromHex(item.context);
    const proof = SigmaProof.fromDict(item.proof);
    assert.equal(dleqVerify(b1, y1, b2, y2, proof, context), true);
    assert.equal(dleqVerify(b1, y1, b2, y2, new SigmaProof(bump(proof.c), proof.s), context), false);
    assert.equal(dleqVerify(b1, y1, b2, y2, new SigmaProof(proof.c, bump(proof.s)), context), false);
    assert.equal(dleqVerify(b1, y1, b2, y2, proof, u('another context')), false);
    assert.equal(dleqVerify(b1, y1, b2, y2.add(b2), proof, context), false);
    assert.equal(dleqVerify(b1, y1.add(b1), b2, y2, proof, context), false);
    assert.equal(dleqVerify(b2, y2, b1, y1, proof, context), false);
  }
});

test('ring signatures made in Python verify, tampered ones do not, and key images agree', () => {
  for (const item of made.ring) {
    const ring = item.ring.map(point);
    const size = ring.length;
    const message = fromHex(item.message);
    const tag = fromHex(item.link_tag);
    const signature = RingSignature.fromObj(item.signature, size);
    assert.equal(verify(message, ring, signature, tag), true, `ring of ${size}`);
    assert.deepEqual(signature.toObj(), item.signature);
    const secret = scalarFromHex(item.signer_secret);
    samePoint(ring[item.signer_index], baseMul(secret), 'signer key');
    samePoint(signature.keyImage, keyImage(secret, tag), 'key image');

    const reject = (changed, what) => {
      assert.equal(verify(message, ring, changed, tag), false, `${what}, ring of ${size}`);
    };
    assert.equal(verify(flipFirst(message), ring, signature, tag), false);
    assert.equal(verify(message, ring, signature, u('another election')), false);
    reject(new RingSignature(signature.keyImage, bump(signature.c0), signature.responses), 'c0 changed');
    reject(new RingSignature(linkBase(tag), signature.c0, signature.responses), 'key image replaced');
    for (const position of new Set([0, item.signer_index, size - 1])) {
      const responses = replaceAt(signature.responses, position, bump(signature.responses[position]));
      reject(new RingSignature(signature.keyImage, signature.c0, responses), `response ${position} changed`);
      const members = replaceAt(ring, position, ring[position].add(G));
      assert.equal(verify(message, members, signature, tag), false, `member ${position} replaced`);
    }
    if (size > 1) {
      const swapped = replaceAt(replaceAt(ring, 0, ring[1]), 1, ring[0]);
      assert.equal(verify(message, swapped, signature, tag), false);
      throwsCrypto(() => RingSignature.fromObj(item.signature, size - 1));
    }
    throwsCrypto(() => RingSignature.fromObj(item.signature, size + 1));

    // The same voter signing here is linked to the ballot signed in Python.
    if (size <= 8) {
      const mine = sign(u('a second ballot'), ring, secret, tag);
      assert.equal(verify(u('a second ballot'), ring, mine, tag), true);
      samePoint(mine.keyImage, signature.keyImage, 'key image of a JavaScript signature');
    }
  }
});

test('set-membership proofs made in Python verify, tampered ones do not', () => {
  for (const item of made.set_membership) {
    const key = point(item.key);
    const ct = Ciphertext.fromObj(item.ciphertext);
    const allowed = item.allowed.map((text) => BigInt(text));
    const context = fromHex(item.context);
    const proof = SetMembershipProof.fromObj(item.proof, allowed.length);
    const what = `set of ${allowed.length}`;
    assert.equal(verifyInSet(key, ct, allowed, proof, context), true, what);
    assert.deepEqual(proof.toObj(), item.proof);

    assert.equal(verifyInSet(key, ct, allowed, proof, u('another context')), false, what);
    assert.equal(verifyInSet(key.add(G), ct, allowed, proof, context), false, what);
    assert.equal(verifyInSet(key, new Ciphertext(ct.a, ct.b.add(G)), allowed, proof, context), false, what);
    assert.equal(verifyInSet(key, new Ciphertext(ct.a.add(G), ct.b), allowed, proof, context), false, what);
    for (const position of new Set([0, allowed.length - 1])) {
      const cs = replaceAt(proof.challenges, position, bump(proof.challenges[position]));
      const ss = replaceAt(proof.responses, position, bump(proof.responses[position]));
      assert.equal(verifyInSet(key, ct, allowed, new SetMembershipProof(cs, proof.responses), context), false, what);
      assert.equal(verifyInSet(key, ct, allowed, new SetMembershipProof(proof.challenges, ss), context), false, what);
    }
    assert.equal(verifyInSet(key, ct, replaceAt(allowed, 0, allowed[0] + 100n), proof, context), false, what);
    if (allowed.length > 1) {
      const reordered = [...allowed.slice(1), allowed[0]];
      assert.equal(verifyInSet(key, ct, reordered, proof, context), false, what);
      assert.equal(verifyInSet(key, ct, allowed.slice(1), proof, context), false, what);
      throwsCrypto(() => SetMembershipProof.fromObj(item.proof, allowed.length - 1));
    }
    if (item.parts !== undefined) {
      const [cx, cy, cz] = item.parts.map((part) => Ciphertext.fromObj(part));
      assert.ok(cx.add(cy).sub(cz).equals(ct), 'the proven ciphertext is the stated combination');
      assert.equal(verifyInSet(key, cx.add(cy).add(cz), allowed, proof, context), false);
      assert.equal(verifyInSet(key, cx, allowed, proof, context), false);
    }
  }
  assert.ok(made.set_membership.some((item) => item.parts !== undefined));
});

test('ciphertexts made in Python decrypt', () => {
  for (const item of made.elgamal) {
    const secret = scalarFromHex(item.secret);
    const message = BigInt(item.message);
    const ct = Ciphertext.fromObj(item.ciphertext);
    samePoint(baseMul(secret), point(item.key), 'encryption key');
    samePoint(decryptPoint(secret, ct), G.mul(message), `decryption of ${item.message}`);
    assert.equal(decrypt(secret, ct, 70000n), message);
    // Exponential ElGamal is malleable by design: a changed ciphertext is another message, not this one.
    assert.equal(decrypt(secret, new Ciphertext(ct.a, ct.b.add(G)), 70001n), message + 1n);
    assert.ok(!decryptPoint(secret + 1n, ct).equals(G.mul(message)));
    if (message > 0n) throwsCrypto(() => decrypt(secret, ct, message - 1n));
  }
});

test('sealed boxes made in Python open, tampered ones do not', async () => {
  for (const item of made.sealed_box) {
    const secret = scalarFromHex(item.recipient_secret);
    const recipient = point(item.recipient);
    const context = fromHex(item.context);
    const shared = point(item.shared_point);
    const box = SealedBox.fromObj(item.box);
    samePoint(baseMul(secret), recipient, 'recipient key');
    assert.equal(verifyBox(recipient, box, context), true);
    assert.deepEqual(box.toObj(), item.box);
    assert.equal(toHex(await openBox(secret, box, context)), item.plaintext);
    samePoint(sharedPoint(secret, box), shared, 'shared point');
    assert.equal(toHex(await openWithSharedPoint(recipient, shared, box, context)), item.plaintext);

    const rejected = async (changed, changedContext = context) => {
      assert.equal(verifyBox(recipient, changed, changedContext), false);
      await rejectsCrypto(() => openBox(secret, changed, changedContext), InvalidProof);
      await rejectsCrypto(() => openWithSharedPoint(recipient, shared, changed, changedContext), InvalidProof);
    };
    await rejected(box, u('another slot'));
    await rejected(new SealedBox(box.ephemeral, flipFirst(box.ciphertext), box.proof));
    const last = box.ciphertext;
    last[last.length - 1] ^= 0x80;
    await rejected(new SealedBox(box.ephemeral, last, box.proof));
    await rejected(new SealedBox(box.ephemeral.add(G), box.ciphertext, box.proof));
    await rejected(new SealedBox(box.ephemeral, box.ciphertext, new SigmaProof(box.proof.c, bump(box.proof.s))));
    await rejected(new SealedBox(box.ephemeral, box.ciphertext, new SigmaProof(bump(box.proof.c), box.proof.s)));
    assert.equal(verifyBox(recipient.add(G), box, context), false);
    // A wrong shared point is an authentication failure of a valid box.
    await assert.rejects(() => openWithSharedPoint(recipient, shared.add(G), box, context), (error) => {
      assert.ok(error instanceof CryptoError && !(error instanceof InvalidProof));
      return true;
    });
    await rejectsCrypto(() => openBox((secret % (N - 1n)) + 1n, box, context));
  }
});
