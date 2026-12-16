// Prints proofs, signatures, ciphertexts and sealed boxes made by the
// JavaScript code, as one canonical JSON document on standard output, for
// tests/interop/test_js_interop.py to verify and open with the Python code.
//
//     node web/tests/interop_make.mjs
//
// Not a test itself (and not named *.test.mjs, so the test runner leaves it
// alone).  It takes no arguments and reads nothing.  The "proofs" object has
// the layout of the "proofs" section of tests/vectors/crypto_v1.json, so one
// Python function checks both directions.
//
// Every secret here is a test key derived from a public label, exactly as
// tools/gen_vectors.py derives its keys, so the Python side can recompute the
// statements instead of trusting the ones printed here.  The proofs use fresh
// randomness and differ on every run.

import { MAX_SET_SIZE, proveBit, proveInSet } from '../js/medivote/bitproof.mjs';
import { canonicalBytes, toHex } from '../js/medivote/codec.mjs';
import { encrypt, rerandomize, sumCiphertexts } from '../js/medivote/elgamal.mjs';
import { G, N, baseMul, hashToPoint, hashToScalar, scalarToHex } from '../js/medivote/group.mjs';
import { utf8 } from '../js/medivote/hash.mjs';
import { pad, seal, sharedPoint } from '../js/medivote/kem.mjs';
import { sign } from '../js/medivote/ring.mjs';
import { dleqProve, schnorrProve } from '../js/medivote/sigma.mjs';

const RING_SIZES = [1, 2, 3, 8, 32];

/** The scalar tools/gen_vectors.py calls vector_key(label). */
function vectorKey(label) {
  return hashToScalar('vectors/key', utf8(label));
}

function schnorrProofs() {
  const other = hashToPoint('vectors/base');
  const cases = [
    ['g', G, 'interop/schnorr'],
    ['empty-context', G, ''],
    ['other-base', other, 'interop/schnorr/other'],
  ];
  return cases.map(([label, base, context]) => {
    const x = vectorKey(`interop/schnorr/${label}`);
    return {
      key_label: `interop/schnorr/${label}`,
      base: base.toHex(),
      public: base.mul(x).toHex(),
      context: toHex(utf8(context)),
      proof: schnorrProve(x, utf8(context), base).toDict(),
    };
  });
}

function dleqProofs() {
  const h = hashToPoint('vectors/base');
  const cases = [
    ['g-h', G, h, 'interop/dleq'],
    ['h-g', h, G, ''],
    ['key-ephemeral', G, baseMul(vectorKey('interop/dleq/ephemeral')), 'complaint'],
  ];
  return cases.map(([label, b1, b2, context]) => {
    const x = vectorKey(`interop/dleq/${label}`);
    return {
      key_label: `interop/dleq/${label}`,
      b1: b1.toHex(),
      y1: b1.mul(x).toHex(),
      b2: b2.toHex(),
      y2: b2.mul(x).toHex(),
      context: toHex(utf8(context)),
      proof: dleqProve(x, b1, b2, utf8(context)).toDict(),
    };
  });
}

function ringCase(size, message, linkTag) {
  const secrets = Array.from({ length: size }, (_, i) => vectorKey(`interop/ring/${size}/${i}`));
  const members = secrets.map((x) => baseMul(x));
  const index = Math.floor((size * 7) / 10);
  const signature = sign(utf8(message), members, secrets[index], utf8(linkTag));
  return {
    message: toHex(utf8(message)),
    link_tag: toHex(utf8(linkTag)),
    ring: members.map((member) => member.toHex()),
    signer_index: index,
    signer_secret: scalarToHex(secrets[index]),
    signature: signature.toObj(),
  };
}

function ringSignatures() {
  const election = (size) => (size !== 2 ? 'interop/election-1' : '');
  return RING_SIZES.map((size) => ringCase(size, `interop/ballot digest/${size}`, election(size)));
}

/** The ring of 8 again: a second ballot in the same election, and one in another election. */
function linkedSignatures() {
  return [
    ringCase(8, 'interop/a second ballot', 'interop/election-1'),
    ringCase(8, 'interop/ballot digest/8', 'interop/election-2'),
  ];
}

function setProofs() {
  const key = baseMul(vectorKey('interop/bitproof/key'));
  const largest = Array.from({ length: MAX_SET_SIZE }, (_, i) => BigInt(i));
  const cases = [
    [0n, [0n, 1n], 'interop/bit/0'],
    [1n, [0n, 1n], 'interop/bit/1'],
    [1n, [0n, 1n], ''],
    [7n, [7n], 'interop/single'],
    [-1n, [-1n, 0n, 5n], 'interop/set'],
    [N - 2n, [5n, 3n, N - 2n, 10n ** 30n, -(10n ** 40n)], 'interop/wide'],
    [15n, largest, 'interop/largest'],
  ];
  const out = cases.map(([value, allowed, context]) => {
    const [ct, r] = encrypt(key, value);
    const proof = proveInSet(key, ct, value, r, allowed, utf8(context));
    return {
      key: key.toHex(),
      ciphertext: ct.toObj(),
      allowed: allowed.map((v) => v.toString()),
      context: toHex(utf8(context)),
      proof: proof.toObj(),
    };
  });
  // The ranking constraint of the pairwise mode: x + y - z is 0 or 1, proven
  // for the combined ciphertext with the combined randomness.
  const [[cx, rx], [cy, ry], [cz, rz]] = [1n, 0n, 1n].map((bit) => encrypt(key, bit));
  const combined = cx.add(cy).sub(cz);
  const context = utf8('interop/triple');
  const proof = proveBit(key, combined, 0n, rx + ry - rz, context);
  out.push({
    key: key.toHex(),
    ciphertext: combined.toObj(),
    allowed: ['0', '1'],
    context: toHex(context),
    proof: proof.toObj(),
    parts: [cx.toObj(), cy.toObj(), cz.toObj()],
  });
  return out;
}

function ciphertexts() {
  const secret = vectorKey('interop/elgamal/secret');
  const key = baseMul(secret);
  return [0n, 1n, 2n, 250n, 70000n].map((message) => {
    const [ct] = encrypt(key, message);
    return { secret: scalarToHex(secret), key: key.toHex(), message: message.toString(), ciphertext: ct.toObj() };
  });
}

/** A small tally: the homomorphic sum of some votes, and a re-randomisation of it. */
function tally() {
  const secret = vectorKey('interop/elgamal/secret');
  const key = baseMul(secret);
  const votes = [1n, 0n, 1n, 1n, 0n, 1n, 1n];
  const encrypted = votes.map((vote) => encrypt(key, vote)[0]);
  const sum = sumCiphertexts(encrypted);
  const [again] = rerandomize(key, sum);
  return {
    secret: scalarToHex(secret),
    key: key.toHex(),
    votes: votes.map((vote) => vote.toString()),
    ciphertexts: encrypted.map((ct) => ct.toObj()),
    sum: sum.toObj(),
    rerandomized: again.toObj(),
    scaled_by_three: sum.scale(3n).toObj(),
    total: votes.reduce((a, b) => a + b, 0n).toString(),
  };
}

async function sealedBoxes() {
  const secret = vectorKey('interop/kem/recipient');
  const recipient = baseMul(secret);
  const large = Uint8Array.from({ length: 1024 }, (_, i) => i % 256);
  const cases = [
    [new Uint8Array(0), ''],
    [utf8('ranking: 3,1,2'), 'election-1/ballot/key-image-01'],
    [pad(utf8('7,3,9,1,4,2,8,5,6,10'), 64), 'election-1/ballot/key-image-02'],
    [large, 'interop/large'],
  ];
  const out = [];
  for (const [plaintext, context] of cases) {
    const box = await seal(recipient, plaintext, utf8(context));
    out.push({
      recipient_secret: scalarToHex(secret),
      recipient: recipient.toHex(),
      context: toHex(utf8(context)),
      plaintext: toHex(plaintext),
      shared_point: sharedPoint(secret, box).toHex(),
      box: box.toObj(),
    });
  }
  return out;
}

const document = {
  format: 'medivote-js-interop',
  version: 1,
  note: 'Test data.  Every secret here is derived from a public label and protects nothing.',
  proofs: {
    schnorr: schnorrProofs(),
    dleq: dleqProofs(),
    ring: ringSignatures(),
    set_membership: setProofs(),
    elgamal: ciphertexts(),
    sealed_box: await sealedBoxes(),
  },
  linked: linkedSignatures(),
  tally: tally(),
};

process.stdout.write(canonicalBytes(document));
