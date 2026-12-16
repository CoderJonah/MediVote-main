// Disjunctive Chaum-Pedersen set-membership proofs.
//
// A port of tests/unit/test_bitproof.py.  The module is checked against an
// independent prover and verifier written here straight from the definition
// (plain point arithmetic, no multiMul), which also pins the Fiat-Shamir
// transcript layout.

import assert from 'node:assert/strict';
import test from 'node:test';

import {
  MAX_SET_SIZE,
  SetMembershipProof,
  proveBit,
  proveInSet,
  verifyBit,
  verifyInSet,
  verifyInSetBatch,
} from '../js/medivote/bitproof.mjs';
import { canonicalBytes, canonicalLoads } from '../js/medivote/codec.mjs';
import { Ciphertext, decrypt, encrypt, rerandomize, sumCiphertexts } from '../js/medivote/elgamal.mjs';
import { G, INFINITY, N, randomScalar, scalarInv, scalarToBytes, scalarToHex } from '../js/medivote/group.mjs';
import { concatBytes } from '../js/medivote/hash.mjs';
import * as sigma from '../js/medivote/sigma.mjs';
import { replaceAt, stuck, throwsCrypto, u, withRandom } from './helpers.mjs';

const SECRET = randomScalar();
const KEY = G.mul(SECRET);
const OTHER_KEY = G.mul(randomScalar());
const CTX = u('medivote/test/election-1/ballot-7');
const BIT = [0n, 1n];

const modN = (value) => ((value % N) + N) % N;
const total = (values) => values.reduce((acc, value) => acc + value, 0n);
const range = (count) => Array.from({ length: count }, (_, i) => BigInt(i));
const append = (bytes, text) => concatBytes(bytes, u(text));

// -- an independent implementation of the protocol ---------------------------------

function fsChallenge(key, ct, values, commitments, context) {
  return sigma.challenge(
    'bitproof/set-membership',
    G.toBytes(),
    key.toBytes(),
    ct.a.toBytes(),
    ct.b.toBytes(),
    concatBytes(...values.map((v) => scalarToBytes(modN(v)))),
    concatBytes(...commitments.map((p) => p.toBytes())),
    context,
  );
}

function referenceCommitments(key, ct, value, c, s) {
  return [G.mul(s).sub(ct.a.mul(c)), key.mul(s).sub(ct.b.sub(G.mul(value)).mul(c))];
}

/** Honest branch `real` with witness `r`; no checks, any list of values. */
function referenceProve(key, ct, r, values, real, context) {
  const cs = values.map(() => randomScalar());
  const ss = values.map(() => randomScalar());
  const w = randomScalar();
  const commitments = [];
  values.forEach((v, i) => {
    if (i === real) commitments.push(G.mul(w), key.mul(w));
    else commitments.push(...referenceCommitments(key, ct, v, cs[i], ss[i]));
  });
  const c = fsChallenge(key, ct, values, commitments, context);
  cs[real] = modN(c - total(cs.filter((_, i) => i !== real)));
  ss[real] = modN(w + cs[real] * r);
  return new SetMembershipProof(cs, ss);
}

function referenceVerify(key, ct, values, proof, context) {
  assert.ok(proof.challenges.length === values.length && proof.responses.length === values.length);
  const commitments = [];
  values.forEach((v, i) => {
    commitments.push(...referenceCommitments(key, ct, v, proof.challenges[i], proof.responses[i]));
  });
  return modN(total(proof.challenges)) === fsChallenge(key, ct, values, commitments, context);
}

/** One honest bit proof for each bit: `[ct, r, proof]` at index 0 and 1. */
const bitCases = BIT.map((bit) => {
  const [ct, r] = encrypt(KEY, bit);
  return [ct, r, proveBit(KEY, ct, bit, r, CTX)];
});

/** A proof for the middle value of a three-element set. */
const tripleCase = (() => {
  const allowed = [0n, 1n, 2n];
  const [ct, r] = encrypt(KEY, 1n);
  return [allowed, ct, r, proveInSet(KEY, ct, 1n, r, allowed, CTX)];
})();

// -- honest path -------------------------------------------------------------------

test('bit proofs verify', () => {
  bitCases.forEach(([ct, r, proof], bit) => {
    assert.equal(verifyBit(KEY, ct, proof, CTX), true);
    assert.equal(verifyInSet(KEY, ct, [0n, 1n], proof, CTX), true);
    assert.equal(verifyBit(KEY, ct, proof, Buffer.from(CTX)), true);
    assert.ok(proof.challenges.length === 2 && proof.responses.length === 2);
    for (const x of [...proof.challenges, ...proof.responses]) assert.ok(typeof x === 'bigint' && x >= 0n && x < N);
    assert.ok(!proveBit(KEY, ct, BigInt(bit), r, CTX).equals(proof)); // proofs are randomised
    assert.ok(Object.isFrozen(proof) && Object.isFrozen(proof.challenges) && Object.isFrozen(proof.responses));
  });
});

test('a bit proof is a set proof for zero and one', () => {
  const [ct, r] = encrypt(KEY, 1n);
  assert.equal(verifyBit(KEY, ct, proveInSet(KEY, ct, 1n, r, [0n, 1n], CTX), CTX), true);
  assert.equal(verifyInSet(KEY, ct, [0n, 1n], proveBit(KEY, ct, 1n, r, CTX), CTX), true);
});

test('every member of a set can be proven', () => {
  const sets = [[0n], [7n], [0n, 1n], [1n, 0n], [0n, 1n, 2n], [-1n, 0n, 1n],
    [5n, 3n, N - 2n, 10n ** 30n, -(10n ** 40n)], range(MAX_SET_SIZE)];
  for (const allowed of sets) {
    const members = allowed.length <= 5 ? allowed : [allowed[0], allowed[allowed.length - 1]];
    for (const value of members) {
      const [ct, r] = encrypt(KEY, value);
      const proof = proveInSet(KEY, ct, value, r, allowed, CTX);
      assert.ok(proof.challenges.length === allowed.length && proof.responses.length === allowed.length);
      assert.equal(verifyInSet(KEY, ct, allowed, proof, CTX), true);
      assert.equal(verifyInSet(KEY, ct, Array.from(allowed), proof, CTX), true);
      assert.equal(verifyInSet(KEY, ct, allowed, proof, append(CTX, 'x')), false);
    }
  }
});

test('agrees with the independent implementation', () => {
  for (const allowed of [[0n, 1n], [-1n, 0n, 2n], [4n]]) {
    allowed.forEach((value, real) => {
      const [ct, r] = encrypt(KEY, value);
      const ours = proveInSet(KEY, ct, value, r, allowed, CTX);
      assert.equal(referenceVerify(KEY, ct, allowed, ours, CTX), true);
      const theirs = referenceProve(KEY, ct, r, allowed, real, CTX);
      assert.equal(referenceVerify(KEY, ct, allowed, theirs, CTX), true);
      assert.equal(verifyInSet(KEY, ct, allowed, theirs, CTX), true);
      assert.equal(verifyInSet(KEY, ct, allowed, theirs, u('other')), false);
    });
  }
});

test('the witness is taken modulo the order', () => {
  const [ct, r] = encrypt(KEY, 1n);
  for (const [value, randomness] of [[1n + N, r], [1n, r + N], [1n - N, r - 2n * N]]) {
    assert.equal(verifyBit(KEY, ct, proveBit(KEY, ct, value, randomness, CTX), CTX), true);
  }
  const [minusOne, r2] = encrypt(KEY, -1n);
  const proof = proveInSet(KEY, minusOne, N - 1n, r2, [-1n, 0n, 1n], CTX);
  assert.equal(verifyInSet(KEY, minusOne, [-1n, 0n, 1n], proof, CTX), true);
});

test('allowed values are compared modulo the order', () => {
  const [ct, , proof] = bitCases[1];
  assert.equal(verifyInSet(KEY, ct, [N, N + 1n], proof, CTX), true);
  assert.equal(verifyInSet(KEY, ct, [-N, 1n - N], proof, CTX), true);
  assert.equal(verifyInSet(KEY, ct, [N + 1n, N], proof, CTX), false);
});

// Proofs made once with the Python module and frozen there: they must keep
// verifying, so the transcript layout cannot change by accident.  Key 7*G;
// ciphertexts encrypt(key, 1, 0x1234) and encrypt(key, -1, 0x5678).
const KAT_KEY = '025cbdf0646e5db4eaa398f365f2ea7a0e3d419b7e0330e39ce92bddedcac4f9bc';
const KAT_BIT_CT = {
  a: '0337a4aef1f8423ca076e4b7d99a8cabff40ddb8231f2a9f01081f15d7fa65c1ba',
  b: '02c743f587d3dec7ab53ec6716c89ecebabb129f8694b27bcd424a49eb67fcc45a',
};
const KAT_BIT_PROOF = {
  c: [
    'bd375f6d2eb894a7a1dff84688a52b361820dea4637ba708867d9bb77206d7ea',
    '250e6c924a4d042d0a90adb3697bb1cfe88a0d62c54caf17135551354336c39d',
  ],
  s: [
    'c9fd6b8468c7107e86e1fae8a2381fc4f57ee2a6ba1777747f629a65ed2f1181',
    'c093fad447cb6357b3b6154bbaea654a3ca0b8ece75ea16a789f2dcf2be301ff',
  ],
};
const KAT_SET_CT = {
  a: '0236298306e869232f364a2daf2000a5b4e990bb249182d7b4ebe02065d8ca1a79',
  b: '0235ecdffee3c0b21903a16f0c08d9ed758f197a170250137a48ed9ba8e17820b5',
};
const KAT_SET_PROOF = {
  c: [
    '62ab13ece0e8e90bdac0a42bae277f0340053c15355b2395bf0e2eaf74c746b0',
    '98998b096b9c1f43ed2221abd3b1a55d0e19af7564ab98c23c6662b1a48ca838',
    'efe7465326a2de5c2e42adaec87c9ce24cdf19b9d871d316672f3f96b5801dba',
  ],
  s: [
    '3ed90d3706f9f2b5b6d8c2456cc8fc0ea3ed617927477e9de8b99da0858048c7',
    '7afeb7fd212d02a9945fd4fdd6ae97b40077d006231fe200cebf6c5aea567610',
    '648dc74e5b374c0b06aaaa3347e0ca8fe13016d37c83c7ebd8ca0ab99e90902d',
  ],
};

test('known answer vectors from the Python implementation', () => {
  const key = G.mul(7n);
  assert.equal(key.toHex(), KAT_KEY);

  let ct = Ciphertext.fromObj(KAT_BIT_CT);
  assert.ok(ct.equals(encrypt(key, 1n, 0x1234n)[0]));
  let proof = SetMembershipProof.fromObj(KAT_BIT_PROOF, 2);
  assert.equal(verifyBit(key, ct, proof, u('medivote/test-vector/bit')), true);
  assert.equal(referenceVerify(key, ct, [0n, 1n], proof, u('medivote/test-vector/bit')), true);
  assert.equal(verifyBit(key, ct, proof, u('medivote/test-vector/set')), false);

  ct = Ciphertext.fromObj(KAT_SET_CT);
  assert.ok(ct.equals(encrypt(key, -1n, 0x5678n)[0]));
  proof = SetMembershipProof.fromObj(KAT_SET_PROOF, 3);
  assert.equal(verifyInSet(key, ct, [-1n, 0n, 5n], proof, u('medivote/test-vector/set')), true);
  assert.equal(verifyInSet(key, ct, [0n, -1n, 5n], proof, u('medivote/test-vector/set')), false);
});

// -- what cannot be proven ---------------------------------------------------------

test('a value outside the set cannot be proven', () => {
  for (const value of [2n, -1n, 3n, N - 1n]) {
    const [ct, r] = encrypt(KEY, value);
    throwsCrypto(() => proveBit(KEY, ct, value, r, CTX)); // honest about the value: not allowed
    for (const claimed of BIT) throwsCrypto(() => proveBit(KEY, ct, claimed, r, CTX)); // lying about the value
  }
  const [ct, r] = encrypt(KEY, 3n);
  throwsCrypto(() => proveInSet(KEY, ct, 3n, r, [0n, 1n, 2n], CTX));
  throwsCrypto(() => proveInSet(KEY, ct, 3n, r, [4n], CTX));
  const wide = [0n, 1n, 2n, 3n];
  assert.equal(verifyInSet(KEY, ct, wide, proveInSet(KEY, ct, 3n, r, wide, CTX), CTX), true);
});

test('prove rejects a witness that does not open the ciphertext', () => {
  const [ct, r] = encrypt(KEY, 1n);
  const [otherCt, otherR] = encrypt(KEY, 1n);
  throwsCrypto(() => proveBit(KEY, ct, 0n, r, CTX)); // allowed value, but not the one encrypted
  throwsCrypto(() => proveBit(KEY, ct, 1n, r + 1n, CTX));
  throwsCrypto(() => proveBit(KEY, ct, 1n, otherR, CTX));
  throwsCrypto(() => proveBit(KEY, otherCt, 1n, r, CTX));
  throwsCrypto(() => proveBit(OTHER_KEY, ct, 1n, r, CTX)); // encrypted under another key
  throwsCrypto(() => proveBit(KEY, new Ciphertext(ct.a, ct.b.add(G)), 1n, r, CTX));
  throwsCrypto(() => proveBit(KEY, new Ciphertext(ct.a.add(G), ct.b), 1n, r, CTX));
  throwsCrypto(() => proveBit(KEY, ct, 1n, 0n, CTX));
  throwsCrypto(() => proveBit(KEY, ct, 1n, N, CTX));
});

function* generate(items) {
  yield* items;
}

test('prove rejects invalid arguments', () => {
  const [ct, r] = encrypt(KEY, 1n);
  const badAllowed = [[], [1n, 1n], [0n, 1n, N + 1n], [1n, 1n - N], range(MAX_SET_SIZE + 1), [0n, true], [0n, '1'],
    [0n, 1], [0, 1], [0n, 1.5], null, undefined, '01', Uint8Array.of(0, 1), BigUint64Array.of(0n, 1n),
    new Set([0n, 1n]), 1n, generate([0n, 1n]), [0n, 1n][Symbol.iterator](), [0n, , 1n], // a sparse array
    { 0: 0n, 1: 1n, length: 2 }];
  for (const allowed of badAllowed) throwsCrypto(() => proveInSet(KEY, ct, 1n, r, allowed, CTX));
  for (const key of [INFINITY, null, undefined, KEY.toBytes(), 5]) throwsCrypto(() => proveBit(key, ct, 1n, r, CTX));
  for (const badCt of [null, undefined, [ct.a, ct.b], ct.toObj(), new Ciphertext(INFINITY, ct.b),
    new Ciphertext(ct.a, INFINITY), new Ciphertext(INFINITY, INFINITY)]) {
    throwsCrypto(() => proveBit(KEY, badCt, 1n, r, CTX));
  }
  for (const value of [true, '1', 1, 1.5, null, undefined]) throwsCrypto(() => proveBit(KEY, ct, value, r, CTX));
  for (const randomness of [true, String(r), 1, 1.5, null, undefined, scalarToBytes(r)]) {
    throwsCrypto(() => proveBit(KEY, ct, 1n, randomness, CTX));
  }
  for (const context of ['ctx', null, undefined, 5, [1, 2], CTX.buffer, new DataView(CTX.buffer)]) {
    throwsCrypto(() => proveBit(KEY, ct, 1n, r, context));
  }
});

test('a ciphertext with no randomness cannot be proven or verified', () => {
  // r = 0 would give a = infinity and b = m*G: the bit in the clear.
  const exposed = new Ciphertext(INFINITY, G);
  throwsCrypto(() => proveBit(KEY, exposed, 1n, 0n, CTX));
  throwsCrypto(() => proveBit(KEY, exposed, 1n, N, CTX));
  assert.equal(verifyBit(KEY, exposed, bitCases[1][2], CTX), false);
});

test('forgeries for a value outside the set do not verify', () => {
  // The best a cheating prover can do is run the protocol for a branch that
  // is false, or simulate every branch and hope the challenges add up.
  const [ct, r] = encrypt(KEY, 2n);
  for (const real of [0, 1]) {
    assert.equal(verifyBit(KEY, ct, referenceProve(KEY, ct, r, [0n, 1n], real, CTX), CTX), false);
  }
  const simulated = new SetMembershipProof([randomScalar(), randomScalar()], [randomScalar(), randomScalar()]);
  assert.equal(verifyBit(KEY, ct, simulated, CTX), false);
  // With the right branch in the list the very same construction is accepted.
  const wide = [0n, 1n, 2n];
  assert.equal(verifyInSet(KEY, ct, wide, referenceProve(KEY, ct, r, wide, 2, CTX), CTX), true);
});

test('a spare challenge cannot absorb the difference', () => {
  // If the verifier tolerated more challenges than branches, this would
  // verify for any ciphertext: the extra challenge is tied to no commitment.
  const [ct] = encrypt(KEY, 5n);
  const allowed = [0n, 1n];
  const cs = [randomScalar(), randomScalar()];
  const ss = [randomScalar(), randomScalar()];
  const commitments = [];
  allowed.forEach((v, i) => commitments.push(...referenceCommitments(KEY, ct, v, cs[i], ss[i])));
  const spare = modN(fsChallenge(KEY, ct, allowed, commitments, CTX) - total(cs));
  assert.equal(modN(total(cs) + spare), fsChallenge(KEY, ct, allowed, commitments, CTX));
  for (const [challenges, responses] of [
    [[...cs, spare], ss],
    [[...cs, spare], [...ss, 0n]],
    [[...cs, spare], [...ss, randomScalar()]],
  ]) {
    const forged = new SetMembershipProof(challenges, responses);
    assert.equal(verifyInSet(KEY, ct, allowed, forged, CTX), false);
    assert.equal(verifyInSetBatch([[KEY, ct, allowed, forged, CTX]]), false);
  }
});

// -- tampering ---------------------------------------------------------------------

test('tampering with any challenge or response', () => {
  const cases = [[tripleCase[0], tripleCase[1], tripleCase[3]], ...bitCases.map(([c, , p]) => [BIT, c, p])];
  for (const [allowed, ct, proof] of cases) {
    assert.equal(verifyInSet(KEY, ct, allowed, proof, CTX), true);
    const size = allowed.length;
    const reject = (challenges, responses) => {
      assert.equal(verifyInSet(KEY, ct, allowed, new SetMembershipProof(challenges, responses), CTX), false);
    };
    for (let i = 0; i < size; i++) {
      for (const delta of [1n, N - 1n]) {
        reject(replaceAt(proof.challenges, i, (proof.challenges[i] + delta) % N), proof.responses);
        reject(proof.challenges, replaceAt(proof.responses, i, (proof.responses[i] + delta) % N));
      }
      reject(replaceAt(proof.challenges, i, 0n), proof.responses);
      reject(proof.challenges, replaceAt(proof.responses, i, 0n));
      // Move challenge from one branch to the next: the sum is unchanged,
      // so only the binding of the commitments can catch it.
      const j = (i + 1) % size;
      let shifted = replaceAt(proof.challenges, i, (proof.challenges[i] + 1n) % N);
      shifted = replaceAt(shifted, j, modN(proof.challenges[j] - 1n));
      assert.equal(modN(total(shifted)), modN(total(proof.challenges)));
      reject(shifted, proof.responses);
    }
    reject(proof.responses, proof.challenges);
    reject([...proof.challenges.slice(1), proof.challenges[0]], [...proof.responses.slice(1), proof.responses[0]]);
  }
});

test('scalars out of range are rejected, not reduced', () => {
  const [ct, , proof] = bitCases[0];
  for (let i = 0; i < 2; i++) {
    for (const wrap of [N, -N, 2n * N]) {
      const badC = new SetMembershipProof(replaceAt(proof.challenges, i, proof.challenges[i] + wrap), proof.responses);
      const badS = new SetMembershipProof(proof.challenges, replaceAt(proof.responses, i, proof.responses[i] + wrap));
      assert.equal(verifyBit(KEY, ct, badC, CTX), false);
      assert.equal(verifyBit(KEY, ct, badS, CTX), false);
    }
  }
});

test('tampering with the ciphertext', () => {
  bitCases.forEach(([ct, , proof], bit) => {
    assert.equal(verifyBit(KEY, new Ciphertext(ct.a.add(G), ct.b), proof, CTX), false);
    assert.equal(verifyBit(KEY, new Ciphertext(ct.a, ct.b.add(G)), proof, CTX), false);
    assert.equal(verifyBit(KEY, new Ciphertext(ct.a, ct.b.sub(G)), proof, CTX), false);
    assert.equal(verifyBit(KEY, new Ciphertext(ct.b, ct.a), proof, CTX), false);
    assert.equal(verifyBit(KEY, ct.neg(), proof, CTX), false);
    assert.equal(verifyBit(KEY, ct.add(ct), proof, CTX), false);
    assert.equal(verifyBit(KEY, ct.scale(2n), proof, CTX), false);
    // Flipping the bit homomorphically (1 - x) keeps it in {0, 1} but must
    // still invalidate the proof.
    const [one] = encrypt(KEY, 1n, 1n);
    assert.equal(verifyBit(KEY, one.sub(ct), proof, CTX), false);
    // Another honest encryption of the same bit is a different statement.
    const [other] = encrypt(KEY, BigInt(bit));
    assert.equal(verifyBit(KEY, other, proof, CTX), false);
  });
});

test('a proof does not verify for a rerandomised ciphertext', () => {
  for (const [ct, , proof] of bitCases) {
    assert.equal(verifyBit(KEY, rerandomize(KEY, ct)[0], proof, CTX), false);
    assert.equal(verifyBit(KEY, rerandomize(KEY, ct, 1n)[0], proof, CTX), false);
  }
  const [allowed, ct, r, proof] = tripleCase;
  const [fresh, added] = rerandomize(KEY, ct);
  assert.equal(verifyInSet(KEY, fresh, allowed, proof, CTX), false);
  // Whoever knows the new randomness can of course prove it afresh.
  const renewed = proveInSet(KEY, fresh, 1n, r + added, allowed, CTX);
  assert.equal(verifyInSet(KEY, fresh, allowed, renewed, CTX), true);
  assert.equal(verifyInSet(KEY, ct, allowed, renewed, CTX), false);
});

test('proofs cannot be moved between ciphertexts', () => {
  const [ct0, , proof0] = bitCases[0];
  const [ct1, , proof1] = bitCases[1];
  assert.equal(verifyBit(KEY, ct0, proof1, CTX), false);
  assert.equal(verifyBit(KEY, ct1, proof0, CTX), false);
  const mixed = new SetMembershipProof(proof0.challenges, proof1.responses);
  assert.ok(!verifyBit(KEY, ct0, mixed, CTX) && !verifyBit(KEY, ct1, mixed, CTX));
});

test('tampering with the key', () => {
  for (const [ct, , proof] of bitCases) {
    assert.equal(verifyBit(OTHER_KEY, ct, proof, CTX), false);
    assert.equal(verifyBit(KEY.add(G), ct, proof, CTX), false);
    assert.equal(verifyBit(KEY.neg(), ct, proof, CTX), false);
    assert.equal(verifyBit(G, ct, proof, CTX), false);
    assert.equal(verifyBit(ct.a, ct, proof, CTX), false);
    assert.equal(verifyBit(INFINITY, ct, proof, CTX), false);
  }
});

test('tampering with the allowed set', () => {
  for (const [ct, , proof] of bitCases) {
    for (const allowed of [[1n, 0n], [0n, 2n], [1n, 2n], [0n, -1n], [2n, 3n], [0n], [1n], [0n, 1n, 2n],
      [0n, 1n, 1n], [0n, 0n], [1n, 1n], [], [0n, 1n, 2n, 3n]]) {
      assert.equal(verifyInSet(KEY, ct, allowed, proof, CTX), false);
    }
  }
  const [allowed, ct, , proof] = tripleCase;
  assert.equal(verifyInSet(KEY, ct, allowed, proof, CTX), true);
  for (const other of [[0n, 2n, 1n], [2n, 1n, 0n], [1n, 0n, 2n], [0n, 1n, 3n], [1n, 2n, 3n], [0n, 1n], [1n],
    [0n, 1n, 2n, 3n]]) {
    assert.equal(verifyInSet(KEY, ct, other, proof, CTX), false);
  }
  assert.equal(verifyBit(KEY, ct, proof, CTX), false);
});

test('tampering with the context', () => {
  const upper = u(new TextDecoder().decode(CTX).toUpperCase());
  for (const [ct, , proof] of bitCases) {
    for (const context of [new Uint8Array(0), concatBytes(CTX, Uint8Array.of(0)), CTX.subarray(0, CTX.length - 1),
      CTX.subarray(1), upper, u('other election'), concatBytes(CTX, CTX)]) {
      assert.equal(verifyBit(KEY, ct, proof, context), false);
    }
  }
  const [ct, r] = bitCases[1];
  const empty = proveBit(KEY, ct, 1n, r, new Uint8Array(0));
  assert.ok(verifyBit(KEY, ct, empty, new Uint8Array(0)) && !verifyBit(KEY, ct, empty, Uint8Array.of(0)));
});

// -- malformed input to the verifier -----------------------------------------------

test('unacceptable allowed lists are rejected even with a valid-looking proof', () => {
  const [ct, r] = encrypt(KEY, 1n);
  // A proof that satisfies every equation for a list with a repeated value.
  for (const values of [[1n, 1n], [0n, 1n, 0n], [1n, 1n + N], [0n, 1n, N]]) {
    const proof = referenceProve(KEY, ct, r, values, values.indexOf(1n), CTX);
    assert.equal(referenceVerify(KEY, ct, values, proof, CTX), true);
    assert.equal(verifyInSet(KEY, ct, values, proof, CTX), false);
  }
  // ... and for a list that is one value too long.
  const tooLong = range(MAX_SET_SIZE + 1);
  const proof = referenceProve(KEY, ct, r, tooLong, 1, CTX);
  assert.equal(referenceVerify(KEY, ct, tooLong, proof, CTX), true);
  assert.equal(verifyInSet(KEY, ct, tooLong, proof, CTX), false);
  assert.equal(verifyInSetBatch([[KEY, ct, tooLong, proof, CTX]]), false);
  // The longest acceptable list still works with the same construction.
  const longest = range(MAX_SET_SIZE);
  assert.equal(verifyInSet(KEY, ct, longest, referenceProve(KEY, ct, r, longest, 1, CTX), CTX), true);
});

test('verify returns false for wrong types and never throws', () => {
  const [ct, , proof] = bitCases[1];
  assert.equal(verifyBit(KEY, ct, proof, CTX), true);
  const badAllowed = [null, undefined, '01', Uint8Array.of(0, 1), BigUint64Array.of(0n, 1n), new Set([0n, 1n]),
    { 0: 0n, 1: 1n }, { 0: 0n, 1: 1n, length: 2 }, 1n, [false, true], [0n, true], [0, 1], [0.5, 1.5], ['0', '1'],
    [0n, null], [0n, undefined], generate([0n, 1n]), [0n, 1n][Symbol.iterator](), [[0n, 1n]]];
  for (const allowed of badAllowed) assert.equal(verifyInSet(KEY, ct, allowed, proof, CTX), false);
  const notKeys = [null, undefined, INFINITY, KEY.toBytes(), KEY.toHex(), 7, [KEY.x, KEY.y], { x: KEY.x, y: KEY.y }];
  for (const key of notKeys) {
    assert.equal(verifyBit(key, ct, proof, CTX), false);
  }
  for (const badCt of [null, undefined, [ct.a, ct.b], ct.toObj(), ct.a, { a: ct.a, b: ct.b },
    new Ciphertext(INFINITY, ct.b), new Ciphertext(ct.a, INFINITY), new Ciphertext(INFINITY, INFINITY), ct.sub(ct)]) {
    assert.equal(verifyBit(KEY, badCt, proof, CTX), false);
  }
  for (const context of [null, undefined, 'ctx', new TextDecoder().decode(CTX), 5, [1], CTX.buffer,
    new DataView(CTX.buffer)]) {
    assert.equal(verifyBit(KEY, ct, proof, context), false);
  }
  const c = Array.from(proof.challenges);
  const s = Array.from(proof.responses);
  const badProofs = [
    null,
    undefined,
    proof.toObj(),
    [c, s],
    { challenges: c, responses: s },
    new SetMembershipProof([], []),
    new SetMembershipProof(c.slice(0, 1), s.slice(0, 1)),
    new SetMembershipProof(c, s.slice(0, 1)),
    new SetMembershipProof(c.slice(0, 1), s),
    new SetMembershipProof([...c, 0n], [...s, 0n]),
    new SetMembershipProof(c, [...s, 0n]),
    new SetMembershipProof([c[0], -1n], s),
    new SetMembershipProof(c, [s[0], -1n]),
    new SetMembershipProof([c[0], N], s),
    new SetMembershipProof(c, [N, s[1]]),
    new SetMembershipProof([c[0], true], s),
    new SetMembershipProof(c, [false, s[1]]),
    new SetMembershipProof([Number(c[0] % 1000n), c[1]], s),
    new SetMembershipProof([1, 2], s),
    new SetMembershipProof([scalarToHex(c[0]), scalarToHex(c[1])], s),
    new SetMembershipProof(c, [null, null]),
    new SetMembershipProof(c, [undefined, s[1]]),
    new SetMembershipProof(null, null),
    new SetMembershipProof(undefined, undefined),
    new SetMembershipProof(scalarToBytes(c[0]), scalarToBytes(s[0])),
    new SetMembershipProof(new Set(c), new Set(s)),
    new SetMembershipProof(BigUint64Array.of(1n, 2n), BigUint64Array.of(3n, 4n)),
    new SetMembershipProof([c[0], , ], s), // eslint-disable-line no-sparse-arrays
  ];
  badProofs.forEach((bad, number) => {
    assert.equal(verifyBit(KEY, ct, bad, CTX), false, `bad proof number ${number}`);
    assert.equal(verifyInSetBatch([[KEY, ct, [0n, 1n], bad, CTX]]), false, `bad proof number ${number}`);
  });
});

test('degenerate proofs with infinite commitments are rejected', () => {
  const [ct, , proof] = bitCases[0];
  // c = s = 0 makes both recomputed commitments of a branch the point at infinity.
  assert.equal(verifyBit(KEY, ct, new SetMembershipProof([0n, 0n], [0n, 0n]), CTX), false);
  assert.equal(verifyBit(KEY, ct, new SetMembershipProof([0n, proof.challenges[1]], [0n, proof.responses[1]]), CTX),
    false);
  assert.equal(verifyBit(KEY, ct, new SetMembershipProof([proof.challenges[0], 0n], [proof.responses[0], 0n]), CTX),
    false);
  // A branch that is true, answered with s = c*r: both commitments vanish.
  const [known, r] = encrypt(KEY, 1n);
  const c = randomScalar();
  const both = new SetMembershipProof([c], [(c * r) % N]);
  assert.ok(G.mul(both.responses[0]).equals(known.a.mul(c)));
  assert.equal(verifyInSet(KEY, known, [1n], both, CTX), false);
  // A false branch (value 0) with s = c*r: only the first commitment vanishes.
  const onlyFirst = new SetMembershipProof([c, randomScalar()], [(c * r) % N, randomScalar()]);
  assert.ok(G.mul(onlyFirst.responses[0]).equals(known.a.mul(c)));
  assert.ok(!KEY.mul(onlyFirst.responses[0]).equals(known.b.mul(c)));
  assert.equal(verifyBit(KEY, known, onlyFirst, CTX), false);
  // Knowing the decryption key one can make only the second commitment vanish.
  const s = (c * (scalarInv(SECRET) + r)) % N;
  const onlySecond = new SetMembershipProof([c, randomScalar()], [s, randomScalar()]);
  assert.ok(!G.mul(s).equals(known.a.mul(c)));
  assert.ok(KEY.mul(s).equals(known.b.mul(c)));
  assert.equal(verifyBit(KEY, known, onlySecond, CTX), false);
});

test('a ciphertext that equals an allowed value in the clear', () => {
  // b - v*G is the point at infinity for v = 1; verification must cope.
  const odd = new Ciphertext(G.mul(randomScalar()), G);
  assert.equal(verifyBit(KEY, odd, bitCases[1][2], CTX), false);
  assert.equal(verifyInSet(KEY, odd, [1n], new SetMembershipProof([5n], [9n]), CTX), false);
});

test('random proofs do not verify', () => {
  const [ct] = encrypt(KEY, 1n);
  for (const size of [1, 2, 4]) {
    const allowed = range(size);
    for (let round = 0; round < 3; round++) {
      const junk = new SetMembershipProof(allowed.map(() => randomScalar()), allowed.map(() => randomScalar()));
      assert.equal(verifyInSet(KEY, ct, allowed, junk, CTX), false);
    }
  }
});

// -- sums of ciphertexts -----------------------------------------------------------

test('linear combination of bits', () => {
  // The ranking constraint: x + y - z in {0, 1}, proven with r_x + r_y - r_z.
  for (const x of BIT) {
    for (const y of BIT) {
      for (const z of BIT) {
        const [cx, rx] = encrypt(KEY, x);
        const [cy, ry] = encrypt(KEY, y);
        const [cz, rz] = encrypt(KEY, z);
        const combined = cx.add(cy).sub(cz);
        const value = x + y - z;
        const randomness = rx + ry - rz; // deliberately not reduced
        if (value === 0n || value === 1n) {
          const proof = proveBit(KEY, combined, value, randomness, CTX);
          assert.equal(verifyBit(KEY, combined, proof, CTX), true);
          assert.equal(verifyBit(KEY, cx.add(cy).add(cz.neg()), proof, CTX), true);
          // The proof speaks about this combination and no other.
          assert.equal(verifyBit(KEY, cx.add(cy).add(cz), proof, CTX), false);
          assert.equal(verifyBit(KEY, cx.sub(cy).sub(cz), proof, CTX), false);
          assert.equal(verifyBit(KEY, cx, proof, CTX), false);
          throwsCrypto(() => proveBit(KEY, combined, value, rx + ry + rz, CTX));
        } else {
          assert.ok(value === -1n || value === 2n); // the two cyclic patterns
          throwsCrypto(() => proveBit(KEY, combined, value, randomness, CTX));
          BIT.forEach((claimed, real) => {
            throwsCrypto(() => proveBit(KEY, combined, claimed, randomness, CTX));
            const forged = referenceProve(KEY, combined, modN(randomness), BIT, real, CTX);
            assert.equal(verifyBit(KEY, combined, forged, CTX), false);
          });
          // It is a member of a wider set, and that can be proven.
          const wide = [-1n, 0n, 1n, 2n];
          const proof = proveInSet(KEY, combined, value, randomness, wide, CTX);
          assert.equal(verifyInSet(KEY, combined, wide, proof, CTX), true);
        }
      }
    }
  }
});

test('scaled and summed ciphertexts', () => {
  const [c1, r1] = encrypt(KEY, 1n);
  const [c2, r2] = encrypt(KEY, 0n);
  const [c3, r3] = encrypt(KEY, 1n);
  const sum = c1.add(c2).add(c3);
  const allowed = [0n, 1n, 2n, 3n];
  let proof = proveInSet(KEY, sum, 2n, r1 + r2 + r3, allowed, CTX);
  assert.equal(verifyInSet(KEY, sum, allowed, proof, CTX), true);
  const doubled = c1.scale(2n);
  proof = proveInSet(KEY, doubled, 2n, 2n * r1, [0n, 2n], CTX);
  assert.equal(verifyInSet(KEY, doubled, [0n, 2n], proof, CTX), true);
  assert.equal(verifyInSet(KEY, c1, [0n, 2n], proof, CTX), false);
});

const PAIRS = [[0, 1], [0, 2], [1, 2]];

/**
 * Encrypt a ranking of three candidates (best first) the way the pairwise mode
 * does.  Returns the encrypted bits by pair and the proof items: one bit proof
 * per pair and one proof that x_01 + x_12 - x_02 is 0 or 1.
 */
function pairwiseBallot(ranking, context) {
  const place = new Map(ranking.map((candidate, position) => [candidate, position]));
  const plain = new Map();
  const cts = new Map();
  const rand = new Map();
  const items = [];
  for (const [i, j] of PAIRS) {
    const name = `${i},${j}`;
    plain.set(name, place.get(i) < place.get(j) ? 1n : 0n);
    const [ct, r] = encrypt(KEY, plain.get(name));
    cts.set(name, ct);
    rand.set(name, r);
    const ctx = append(context, `/pair/${i}/${j}`);
    items.push([KEY, ct, BIT, proveBit(KEY, ct, plain.get(name), r, ctx), ctx]);
  }
  const combined = cts.get('0,1').add(cts.get('1,2')).sub(cts.get('0,2'));
  const value = plain.get('0,1') + plain.get('1,2') - plain.get('0,2');
  const randomness = rand.get('0,1') + rand.get('1,2') - rand.get('0,2');
  const ctx = append(context, '/triple/0/1/2');
  items.push([KEY, combined, BIT, proveBit(KEY, combined, value, randomness, ctx), ctx]);
  return [cts, items];
}

test('pairwise ballots end to end', () => {
  const rankings = [[0, 1, 2], [2, 0, 1], [1, 0, 2]];
  const ballots = rankings.map((ranking, number) => pairwiseBallot(ranking, u(`election/ballot-${number}`)));
  for (const [, items] of ballots) {
    assert.equal(items.length, 3 + 1);
    assert.equal(verifyInSetBatch(items), true);
  }
  // A proof lifted from another ballot does not fit, even for the same pair.
  const first = ballots[0][1];
  const second = ballots[1][1];
  assert.equal(verifyInSetBatch([first[0], [first[1][0], first[1][1], first[1][2], second[1][3], first[1][4]]]), false);
  assert.equal(verifyInSet(first[0][0], first[0][1], first[0][2], first[0][3], second[0][4]), false);
  // Only totals are decrypted: how many voters prefer i to j.
  for (const [i, j] of PAIRS) {
    const sum = sumCiphertexts(ballots.map(([cts]) => cts.get(`${i},${j}`)));
    const expected = rankings.filter((ranking) => ranking.indexOf(i) < ranking.indexOf(j)).length;
    assert.equal(decrypt(SECRET, sum, BigInt(rankings.length)), BigInt(expected));
  }
});

test('a cyclic ballot cannot be proven consistent', () => {
  // 0 beats 1, 1 beats 2, 2 beats 0: every bit is fine, the triple is not.
  let [c01, r01] = encrypt(KEY, 1n);
  let [c12, r12] = encrypt(KEY, 1n);
  let [c02, r02] = encrypt(KEY, 0n);
  for (const [ct, r, bit] of [[c01, r01, 1n], [c12, r12, 1n], [c02, r02, 0n]]) {
    assert.equal(verifyBit(KEY, ct, proveBit(KEY, ct, bit, r, CTX), CTX), true);
  }
  let combined = c01.add(c12).sub(c02);
  for (const claimed of [0n, 1n, 2n]) throwsCrypto(() => proveBit(KEY, combined, claimed, r01 + r12 - r02, CTX));
  // The other cycle: 1 beats 0, 2 beats 1, 0 beats 2 gives -1.
  [c01, r01] = encrypt(KEY, 0n);
  [c12, r12] = encrypt(KEY, 0n);
  [c02, r02] = encrypt(KEY, 1n);
  combined = c01.add(c12).sub(c02);
  for (const claimed of [0n, 1n, -1n]) throwsCrypto(() => proveBit(KEY, combined, claimed, r01 + r12 - r02, CTX));
});

// -- hedged randomness -------------------------------------------------------------

test('all prover randomness is hedged with the witness', () => {
  // With a stuck random number generator the proof still depends on the secret.
  const allowed = [0n, 1n, 2n];
  const [ct, r] = encrypt(KEY, 1n, 12345n);
  const [otherCt, otherR] = encrypt(KEY, 1n, 54321n);
  const frozen = (fn) => withRandom(stuck(0x00), fn);
  const first = frozen(() => proveInSet(KEY, ct, 1n, r, allowed, CTX));
  const second = frozen(() => proveInSet(KEY, ct, 1n, r, allowed, CTX));
  // Every scalar comes from deriveNonce (secret + statement + the stuck
  // bytes), so the proof is repeatable: nothing was drawn from elsewhere.
  assert.ok(first.equals(second));
  assert.equal(verifyInSet(KEY, ct, allowed, first, CTX), true);
  const scalarsOf = (proof) => [...proof.challenges, ...proof.responses];
  assert.equal(new Set(scalarsOf(first)).size, 6);
  // Another context or another witness gives unrelated simulated branches.
  const otherContext = frozen(() => proveInSet(KEY, ct, 1n, r, allowed, append(CTX, '!')));
  const otherWitness = frozen(() => proveInSet(KEY, otherCt, 1n, otherR, allowed, CTX));
  for (const other of [otherContext, otherWitness]) {
    const seen = new Set(scalarsOf(first));
    assert.ok(scalarsOf(other).every((x) => !seen.has(x)));
  }

  // The honest branch's nonce w shows as its commitment w*G = s*G - c*a.  It
  // must never repeat across contexts or statements for one witness: two
  // responses under the same nonce would give the randomness away.
  const honestCommitment = (proof, values) => {
    const i = values.indexOf(1n);
    return G.mul(proof.responses[i]).sub(ct.a.mul(proof.challenges[i]));
  };
  assert.ok(honestCommitment(first, allowed).equals(honestCommitment(second, allowed)));
  assert.ok(!honestCommitment(otherContext, allowed).equals(honestCommitment(first, allowed)));
  const narrower = frozen(() => proveInSet(KEY, ct, 1n, r, [0n, 1n], CTX));
  assert.equal(verifyBit(KEY, ct, narrower, CTX), true);
  assert.ok(!honestCommitment(narrower, [0n, 1n]).equals(honestCommitment(first, allowed)));
  // With the generator working again the same statement gives a new proof.
  assert.ok(!proveInSet(KEY, ct, 1n, r, allowed, CTX).equals(first));
});

// -- encoding ----------------------------------------------------------------------

test('encoding round trip', () => {
  const proofs = [...bitCases.map(([, , p]) => p), tripleCase[3]];
  for (const proof of proofs) {
    const obj = proof.toObj();
    const size = proof.challenges.length;
    assert.deepEqual(Object.keys(obj).sort(), ['c', 's']);
    assert.ok(Array.isArray(obj.c) && Array.isArray(obj.s));
    assert.ok(obj.c.length === size && obj.s.length === size);
    for (const text of [...obj.c, ...obj.s]) assert.match(text, /^[0-9a-f]{64}$/);
    assert.deepEqual(obj.c, proof.challenges.map(scalarToHex));
    assert.deepEqual(obj.s, proof.responses.map(scalarToHex));
    assert.ok(SetMembershipProof.fromObj(obj).equals(proof));
    assert.ok(SetMembershipProof.fromObj(obj, size).equals(proof));
    assert.ok(SetMembershipProof.fromObj(obj, null).equals(proof));
    assert.ok(SetMembershipProof.fromObj(canonicalLoads(canonicalBytes(obj))).equals(proof));
    assert.deepEqual(SetMembershipProof.fromObj(obj).toObj(), obj);
  }
  const [allowed, ct, , proof] = tripleCase;
  const decoded = SetMembershipProof.fromObj(canonicalLoads(canonicalBytes(proof.toObj())), 3);
  assert.equal(verifyInSet(KEY, ct, allowed, decoded, CTX), true);
  assert.ok(!proof.equals(bitCases[0][2]) && !proof.equals(null) && !proof.equals(proof.toObj()));
});

test('zero scalars and the largest proof can be encoded', () => {
  const proof = new SetMembershipProof([0n, N - 1n], [N - 1n, 0n]);
  assert.ok(SetMembershipProof.fromObj(proof.toObj()).equals(proof));
  const big = new SetMembershipProof(range(MAX_SET_SIZE), range(MAX_SET_SIZE));
  assert.ok(SetMembershipProof.fromObj(big.toObj(), MAX_SET_SIZE).equals(big));
});

test('toObj rejects scalars that have no encoding', () => {
  for (const [challenges, responses] of [[[N, 1n], [1n, 1n]], [[1n, 1n], [1n, -1n]], [[true, 1n], [1n, 1n]],
    [[1n, 1n], [1n, '1']], [[1, 1n], [1n, 1n]], [null, [1n]], [[1n], undefined], ['ab', 'cd']]) {
    throwsCrypto(() => new SetMembershipProof(challenges, responses).toObj());
  }
});

test('fromObj is strict', () => {
  const proof = bitCases[0][2];
  const good = proof.toObj();
  const c = good.c;
  const s = good.s;
  const over = scalarToHex(N - 1n).slice(0, -2) + 'ff'; // a value >= N
  assert.ok(BigInt('0x' + over) >= N);
  const tooMany = range(MAX_SET_SIZE + 1).map(scalarToHex);
  const raw = (hex) => Uint8Array.from(hex.match(/../g), (h) => parseInt(h, 16));
  const badObjects = [
    null, undefined, [], [c, s], 'cs', 7, proof, new Map(Object.entries(good)),
    {},
    { c },
    { s },
    { c, s, x: [] },
    { c, S: s },
    { challenges: c, responses: s },
    { c, s: null },
    { c, s: undefined },
    { c: c[0], s: s[0] },
    { c: c.join(''), s: s.join('') },
    { c: { 0: c[0], 1: c[1] }, s },
    { c: { 0: c[0], 1: c[1], length: 2 }, s },
    { c: new Set(c), s },
    { c: [], s: [] },
    { c, s: s.slice(0, 1) },
    { c: c.slice(0, 1), s },
    { c: [...c, c[0]], s },
    { c: tooMany, s: tooMany },
    { c: [c[0].toUpperCase(), c[1]], s },
    { c, s: [s[0], s[1].toUpperCase()] },
    { c: [c[0].slice(0, -2), c[1]], s },
    { c: [c[0] + '00', c[1]], s },
    { c: ['0x' + c[0].slice(2), c[1]], s },
    { c: [' ' + c[0].slice(1), c[1]], s },
    { c: [c[0].slice(0, 62) + '  ', c[1]], s },
    { c: ['zz'.repeat(32), c[1]], s },
    { c: [over, c[1]], s },
    { c, s: [s[0], over] },
    { c, s: [s[0], '0'.repeat(63) + 'g'] },
    { c: [BigInt('0x' + c[0]), BigInt('0x' + c[1])], s },
    { c: [1, 2], s: [3, 4] },
    { c: [true, false], s },
    { c: [null, c[1]], s },
    { c: [undefined, c[1]], s },
    { c: [raw(c[0]), raw(c[1])], s },
    { c: [[c[0]], [c[1]]], s },
  ];
  badObjects.forEach((bad, number) => {
    assert.throws(() => SetMembershipProof.fromObj(bad), { name: 'CryptoError' }, `bad object number ${number}`);
    assert.throws(() => SetMembershipProof.fromObj(bad, 2), { name: 'CryptoError' }, `bad object number ${number}`);
  });
  assert.ok(SetMembershipProof.fromObj(good, 2).equals(proof));
});

test('fromObj enforces the expected size', () => {
  const bitProof = bitCases[0][2];
  const triple = tripleCase[3];
  assert.ok(SetMembershipProof.fromObj(bitProof.toObj(), 2).equals(bitProof));
  assert.ok(SetMembershipProof.fromObj(triple.toObj(), 3).equals(triple));
  for (const [obj, size] of [[bitProof.toObj(), 1], [bitProof.toObj(), 3], [triple.toObj(), 2],
    [triple.toObj(), MAX_SET_SIZE]]) {
    throwsCrypto(() => SetMembershipProof.fromObj(obj, size));
  }
  for (const size of [0, -1, MAX_SET_SIZE + 1, true, '2', 2.5, [2], 2n, NaN, {}]) {
    throwsCrypto(() => SetMembershipProof.fromObj(bitProof.toObj(), size));
  }
});

// -- batch verification ------------------------------------------------------------

/** Valid items that differ in key, set, set size and context. */
const batchItems = (() => {
  const items = bitCases.map(([ct, , proof]) => [KEY, ct, [0n, 1n], proof, CTX]);
  items.push([KEY, tripleCase[1], tripleCase[0], tripleCase[3], CTX]);
  let [ct, r] = encrypt(OTHER_KEY, 4n);
  items.push([OTHER_KEY, ct, [4n], proveInSet(OTHER_KEY, ct, 4n, r, [4n], u('other')), u('other')]);
  [ct, r] = encrypt(KEY, -1n);
  const wide = [-1n, 0n, 1n, 2n];
  const empty = new Uint8Array(0);
  items.push([KEY, ct, wide, proveInSet(KEY, ct, -1n, r, wide, empty), empty]);
  return items;
})();

test('batch accepts exactly when every item verifies', () => {
  assert.ok(batchItems.every((item) => verifyInSet(...item)));
  assert.equal(verifyInSetBatch(batchItems), true);
  assert.equal(verifyInSetBatch(batchItems.slice(0, 1)), true);
  assert.equal(verifyInSetBatch([...batchItems, ...batchItems]), true);
  assert.equal(verifyInSetBatch(batchItems.map((item) => Array.from(item))), true);
  assert.equal(verifyInSetBatch([]), true);
});

test('one bad item anywhere fails the batch', () => {
  const items = [batchItems[0], batchItems[1], batchItems[3]]; // first, middle and last position
  assert.equal(verifyInSetBatch(items), true);
  items.forEach(([key, ct, allowed, proof, context], position) => {
    const badVariants = [
      [key, ct, allowed, proof, append(context, '!')],
      [key, new Ciphertext(ct.a, ct.b.add(G)), allowed, proof, context],
      [key.add(G), ct, allowed, proof, context],
      [key, ct, allowed.map((v) => v + 1n), proof, context],
      [key, ct, allowed,
        new SetMembershipProof(proof.challenges, replaceAt(proof.responses, 0, (proof.responses[0] + 1n) % N)),
        context],
      [key, ct, allowed,
        new SetMembershipProof(replaceAt(proof.challenges, -1, (proof.challenges.at(-1) + 1n) % N), proof.responses),
        context],
    ];
    for (const bad of badVariants) {
      assert.equal(verifyInSet(...bad), false);
      assert.equal(verifyInSetBatch(replaceAt(items, position, bad)), false);
    }
  });
});

test('batch agrees with single verification on mixed input', () => {
  const [ct, r] = encrypt(KEY, 2n);
  const forged = [KEY, ct, [0n, 1n], referenceProve(KEY, ct, r, [0n, 1n], 0, CTX), CTX];
  const swapped = [batchItems[0][0], batchItems[1][1], ...batchItems[0].slice(2)];
  const candidates = [batchItems[0], forged, batchItems[3], swapped];
  const single = candidates.map((item) => verifyInSet(...item));
  assert.deepEqual(single, [true, false, true, false]);
  for (let mask = 0; mask < 1 << candidates.length; mask++) {
    const chosen = candidates.map((_, i) => i).filter((i) => (mask >> i) & 1);
    const expected = chosen.every((i) => single[i]);
    assert.equal(verifyInSetBatch(chosen.map((i) => candidates[i])), expected);
  }
});

test('batch rejects malformed batches and items', () => {
  const good = batchItems[0];
  const [key, ct, allowed, proof, context] = good;
  assert.equal(verifyInSetBatch(null), false);
  assert.equal(verifyInSetBatch(undefined), false);
  assert.equal(verifyInSetBatch(good), false); // one item instead of a list of items
  assert.equal(verifyInSetBatch(batchItems[Symbol.iterator]()), false);
  assert.equal(verifyInSetBatch(new Set(batchItems)), false);
  assert.equal(verifyInSetBatch({ 0: good }), false);
  assert.equal(verifyInSetBatch({ 0: good, length: 1 }), false);
  const malformed = [
    null,
    undefined,
    [],
    [key, ct, allowed, proof],
    [key, ct, allowed, proof, context, u('extra')],
    [key, ct, proof, allowed, context],
    [INFINITY, ct, allowed, proof, context],
    [key, new Ciphertext(INFINITY, ct.b), allowed, proof, context],
    [key, new Ciphertext(ct.a, INFINITY), allowed, proof, context],
    [key, ct, [0n, 0n], proof, context],
    [key, ct, [0, 1], proof, context],
    [key, ct, Uint8Array.of(0, 1), proof, context],
    [key, ct, allowed, proof, 'context'],
    [key, ct, allowed, null, context],
    [key, ct, allowed, new SetMembershipProof([0n, 0n], [0n, 0n]), context],
    'abcde',
    { key },
    { 0: key, 1: ct, 2: allowed, 3: proof, 4: context, length: 5 },
  ];
  malformed.forEach((item, number) => {
    assert.equal(verifyInSetBatch([item]), false, `malformed item number ${number}`);
    assert.equal(verifyInSetBatch([good, item]), false);
    assert.equal(verifyInSetBatch([item, good]), false);
  });
});

test('batch checks every shape before doing any arithmetic', () => {
  // The Python test counts calls to the arithmetic.  A module-private function
  // cannot be wrapped from here, so this measures instead: a batch of 150
  // valid items takes hundreds of milliseconds to verify, the same batch with
  // one malformed item at the end must come back without doing that work.
  const valid = Array(150).fill(batchItems[0]);
  const bad = [batchItems[0][0], batchItems[0][1], batchItems[0][2], new SetMembershipProof([1n], [1n]), CTX];
  const clock = (fn) => {
    const start = process.hrtime.bigint();
    const result = fn();
    return [result, Number(process.hrtime.bigint() - start) / 1e6];
  };
  const [accepted, full] = clock(() => verifyInSetBatch(valid));
  assert.equal(accepted, true);
  let quickest = Infinity;
  for (let round = 0; round < 3; round++) {
    const [rejected, elapsed] = clock(() => verifyInSetBatch([...valid, bad]));
    assert.equal(rejected, false);
    quickest = Math.min(quickest, elapsed);
  }
  assert.ok(quickest * 20 < full, `rejecting took ${quickest} ms, verifying ${full} ms`);
});
