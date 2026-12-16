// Independent review: the JavaScript half of the differential test.
//
// tests/interop/test_js_review.py builds a few thousand seeded cases, each an
// input with the verdict of the Python implementation, and runs this file with
//
//     MEDIVOTE_REVIEW_CASES=<cases.json> MEDIVOTE_REVIEW_MADE=<made.json>
//
// Every `judge*` function below is the mirror of the Python function of the
// same name: it must produce the same accept or reject and the same bytes.
// The last test makes proofs, signatures and boxes for the statements the
// Python side asked for and writes them out for Python to verify.
//
// Without the environment variable there is nothing to compare against and
// the tests are skipped (run the Python test, or `node --test web/tests/` for
// everything that needs no Python).

import assert from 'node:assert/strict';
import { readFileSync, writeFileSync } from 'node:fs';
import { test } from 'node:test';
import { isDeepStrictEqual } from 'node:util';

import { SetMembershipProof, proveInSet, verifyInSet, verifyInSetBatch } from '../js/medivote/bitproof.mjs';
import { canonicalBytes, canonicalLoads, fromHex, hashObj, taggedHash, toHex } from '../js/medivote/codec.mjs';
import { Ciphertext, decrypt, encrypt, sumCiphertexts } from '../js/medivote/elgamal.mjs';
import { CryptoError, EncodingError, MediVoteError } from '../js/medivote/errors.mjs';
import { Point, baseMul, hashToPoint, hashToScalar, multiMul, scalarFromHex, scalarToHex } from '../js/medivote/group.mjs';
import { concatBytes, sha256, sha512 } from '../js/medivote/hash.mjs';
import { SealedBox, openBox, openWithSharedPoint, pad, seal, unpad, verifyBox } from '../js/medivote/kem.mjs';
import { RingSignature, sign, verify } from '../js/medivote/ring.mjs';
import { SigmaProof, challenge, dleqProve, dleqVerify, schnorrProve, schnorrVerify } from '../js/medivote/sigma.mjs';
import { stuck, withRandom } from './helpers.mjs';

const CASES_PATH = process.env.MEDIVOTE_REVIEW_CASES;
const MADE_PATH = process.env.MEDIVOTE_REVIEW_MADE;
const skip = CASES_PATH ? false : 'needs MEDIVOTE_REVIEW_CASES (run tests/interop/test_js_review.py)';
const document = CASES_PATH ? JSON.parse(readFileSync(CASES_PATH, 'utf8')) : { cases: [], requests: [] };

/** Transport hex to bytes, independent of the module under test. */
const raw = (hex) => new Uint8Array(Buffer.from(hex, 'hex'));

/** The value, or the name of the package error that was thrown; anything else propagates. */
function guard(fn) {
  try {
    return fn();
  } catch (error) {
    if (error instanceof MediVoteError) return { error: error.constructor.name };
    throw error;
  }
}

async function guardAsync(fn) {
  try {
    return await fn();
  } catch (error) {
    if (error instanceof MediVoteError) return { error: error.constructor.name };
    throw error;
  }
}

/** `fn()` or `null` when it throws the expected package error. */
function decode(fn, type = CryptoError) {
  try {
    return [fn()];
  } catch (error) {
    if (error instanceof type) return null;
    throw error;
  }
}

const hexOrInf = (point) => (point.isInfinity ? 'inf' : point.toHex());

const judges = {
  loads(i) {
    const decoded = decode(() => canonicalLoads(raw(i.data)), EncodingError);
    if (decoded === null) return { ok: false };
    return { ok: true, bytes: toHex(canonicalBytes(decoded[0])), hash: toHex(hashObj('review/obj', decoded[0])) };
  },

  hex(i) {
    const decoded = decode(() => fromHex(i.text, i.length), EncodingError);
    return decoded === null ? { ok: false } : { ok: true, hex: Buffer.from(decoded[0]).toString('hex') };
  },

  point(i) {
    const decoded = decode(() => Point.fromHex(i.text));
    if (decoded === null) return { ok: false };
    return { ok: true, hex: decoded[0].toHex(), mul: hexOrInf(decoded[0].mul(BigInt(i.k))) };
  },

  scalar(i) {
    const decoded = decode(() => scalarFromHex(i.text, i.allow_zero));
    return decoded === null ? { ok: false } : { ok: true, value: decoded[0].toString() };
  },

  hash(i) {
    const parts = i.parts.map(raw);
    const whole = concatBytes(...parts);
    return {
      tagged: toHex(taggedHash(i.tag, ...parts)),
      h2s: scalarToHex(hashToScalar(i.tag, ...parts)),
      h2p: hashToPoint(i.tag, ...parts).toHex(),
      challenge: scalarToHex(challenge(i.tag, ...parts)),
      sha256: toHex(sha256(whole)),
      sha512: toHex(sha512(whole)),
    };
  },

  multimul(i) {
    const pairs = i.pairs.map(([k, p]) => [BigInt(k), Point.fromHex(p)]);
    let total = Point.infinity();
    for (const [k, p] of pairs) total = total.add(p.mul(k));
    const first = pairs[0][1];
    return {
      multi: hexOrInf(multiMul(pairs)),
      one_by_one: hexOrInf(total),
      double: hexOrInf(first.add(first)),
      cancel: hexOrInf(first.sub(first)),
      neg: hexOrInf(first.neg()),
    };
  },

  schnorr(i) {
    const decoded = decode(() => SigmaProof.fromDict(i.proof));
    if (decoded === null) return { decoded: false, valid: false };
    return {
      decoded: true,
      valid: schnorrVerify(Point.fromHex(i.y), decoded[0], raw(i.context), Point.fromHex(i.base)),
    };
  },

  dleq(i) {
    const decoded = decode(() => SigmaProof.fromDict(i.proof));
    if (decoded === null) return { decoded: false, valid: false };
    const [b1, y1, b2, y2] = ['b1', 'y1', 'b2', 'y2'].map((name) => Point.fromHex(i[name]));
    return { decoded: true, valid: dleqVerify(b1, y1, b2, y2, decoded[0], raw(i.context)) };
  },

  ring(i) {
    const decoded = decode(() => RingSignature.fromObj(i.sig, i.expected_size));
    if (decoded === null) return { decoded: false, valid: false };
    const members = i.ring.map((text) => Point.fromHex(text));
    return {
      decoded: true,
      valid: verify(raw(i.message), members, decoded[0], raw(i.tag)),
      image: decoded[0].keyImage.toHex(),
    };
  },

  elgamal(i) {
    const decoded = decode(() => Ciphertext.fromObj(i.a));
    if (decoded === null) return { decoded: false };
    const a = decoded[0];
    const b = Ciphertext.fromObj(i.b);
    const k = BigInt(i.k);
    const secret = BigInt(i.secret);
    return {
      decoded: true,
      add: guard(() => a.add(b).toObj()),
      sub: guard(() => a.sub(b).toObj()),
      self_sub: guard(() => a.sub(a).toObj()),
      neg: guard(() => a.neg().toObj()),
      scale: guard(() => a.scale(k).toObj()),
      sum: guard(() => sumCiphertexts([a, b, a]).toObj()),
      plain: guard(() => decrypt(secret, a, BigInt(i.max)).toString()),
    };
  },

  bit(i) {
    const decoded = decode(() => SetMembershipProof.fromObj(i.proof, i.expected_size));
    if (decoded === null) return { decoded: false, valid: false };
    const ct = Ciphertext.fromObj(i.ct);
    const allowed = i.allowed.map((text) => BigInt(text));
    const key = Point.fromHex(i.key);
    const context = raw(i.context);
    return {
      decoded: true,
      valid: verifyInSet(key, ct, allowed, decoded[0], context),
      batch: verifyInSetBatch([[key, ct, allowed, decoded[0], context]]),
    };
  },

  async box(i) {
    const decoded = decode(() => (i.limit === null ? SealedBox.fromObj(i.box) : SealedBox.fromObj(i.box, i.limit)));
    if (decoded === null) return { decoded: false };
    const box = decoded[0];
    const recipient = Point.fromHex(i.recipient);
    const context = raw(i.context);
    const secret = BigInt(i.secret);
    const out = {
      decoded: true,
      verified: verifyBox(recipient, box, context),
      opened: await guardAsync(async () => toHex(await openBox(secret, box, context))),
      reencoded: box.toObj(),
    };
    if (i.shared !== null) {
      const shared = Point.fromHex(i.shared);
      out.opened_shared = await guardAsync(async () => toHex(await openWithSharedPoint(recipient, shared, box, context)));
    }
    return out;
  },

  pad(i) {
    const data = raw(i.data);
    return {
      pad: guard(() => toHex(pad(data, i.size))),
      unpad: guard(() => toHex(unpad(data))),
    };
  },
};

let judged = 0;

for (const kind of Object.keys(judges)) {
  test(`differential: ${kind} agrees with Python on every case`, { skip }, async () => {
    const cases = document.cases.filter((item) => item.kind === kind);
    assert.ok(cases.length > 0, `no ${kind} cases in the file`);
    const disagreements = [];
    for (const item of cases) {
      let mine;
      try {
        mine = await judges[kind](item.in);
      } catch (error) {
        mine = { threw: `${error?.constructor?.name}: ${error?.message}` };
      }
      judged += 1;
      if (!isDeepStrictEqual(mine, item.out)) {
        disagreements.push({ in: item.in, python: item.out, javascript: mine });
      }
    }
    assert.equal(
      disagreements.length,
      0,
      `${disagreements.length} of ${cases.length} ${kind} cases disagree; first ones:\n` +
        JSON.stringify(disagreements.slice(0, 4), null, 1).slice(0, 6000),
    );
  });
}

test('differential: every case in the file has a judge', { skip }, () => {
  const unknown = document.cases.filter((item) => !(item.kind in judges));
  assert.equal(unknown.length, 0);
});

// -- the other direction: objects made here, checked by Python ------------------------

/**
 * Make what the request asks for.  A request with `stuck` is made while the
 * random number generator returns only that byte; the Python side does the
 * same and the two results must be identical (see test_js_review.py).
 */
function make(request) {
  if (request.stuck === undefined) return makeNow(request);
  assert.ok(['schnorr', 'dleq', 'ring', 'bit', 'box'].includes(request.kind) && Number.isInteger(request.stuck));
  return withRandom(stuck(request.stuck), () => makeNow(request));
}

async function makeNow(request) {
  const context = request.context === undefined ? new Uint8Array(0) : raw(request.context);
  switch (request.kind) {
    case 'schnorr':
      return schnorrProve(BigInt(request.x), context, Point.fromHex(request.base)).toDict();
    case 'dleq':
      return dleqProve(BigInt(request.x), Point.fromHex(request.b1), Point.fromHex(request.b2), context).toDict();
    case 'ring': {
      const members = request.ring.map((text) => Point.fromHex(text));
      return sign(raw(request.message), members, BigInt(request.secret), raw(request.tag)).toObj();
    }
    case 'bit': {
      const key = Point.fromHex(request.key);
      const allowed = request.allowed.map((text) => BigInt(text));
      const [ct, r] = encrypt(key, BigInt(request.value), BigInt(request.randomness));
      return { ct: ct.toObj(), proof: proveInSet(key, ct, BigInt(request.value), r, allowed, context).toObj() };
    }
    case 'box':
      return (await seal(baseMul(BigInt(request.secret)), raw(request.plaintext), context)).toObj();
    default:
      throw new Error(`unknown request kind ${request.kind}`);
  }
}

test('differential: make proofs, signatures and boxes for Python to check', { skip }, async () => {
  const made = [];
  for (const request of document.requests) made.push(await make(request));
  assert.equal(made.length, document.requests.length);
  if (MADE_PATH) writeFileSync(MADE_PATH, JSON.stringify({ count: judged, made }));
});
