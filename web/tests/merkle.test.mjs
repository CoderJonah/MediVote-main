// merkle.mjs against the Python node (medivote/crypto/merkle.py) and against its own rules.

import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';

import { fromHex, toHex } from '../js/medivote/codec.mjs';
import { CryptoError } from '../js/medivote/errors.mjs';
import {
  EMPTY_ROOT,
  MAX_LEAVES,
  leafHash,
  merkleProof,
  merkleRoot,
  nodeHash,
  verifyMerkleProof,
} from '../js/medivote/merkle.mjs';

const here = dirname(fileURLToPath(import.meta.url));
const vectorsFile =
  process.env.MEDIVOTE_BALLOT_VECTORS || join(here, '..', '..', 'tests', 'vectors', 'ballot_v1.json');
const V = JSON.parse(readFileSync(vectorsFile, 'utf8')).deterministic.merkle;
const TREES = V.trees.map((tree) => ({
  leaves: tree.leaves.map((hex) => fromHex(hex)),
  root: fromHex(tree.root),
  proofs: tree.proofs.map((proof) => proof.map((hex) => fromHex(hex))),
}));

test('merkle: roots and proofs agree with Python for every tree size', () => {
  assert.ok(TREES.length >= 10);
  assert.equal(toHex(EMPTY_ROOT), V.empty_root);
  assert.equal(toHex(merkleRoot([])), V.empty_root);
  TREES.forEach((tree, t) => {
    assert.equal(toHex(merkleRoot(tree.leaves)), V.trees[t].root);
    tree.leaves.forEach((leaf, index) => {
      assert.deepEqual(merkleProof(tree.leaves, index).map(toHex), V.trees[t].proofs[index]);
      assert.equal(verifyMerkleProof(tree.root, leaf, index, tree.leaves.length, tree.proofs[index]), true);
    });
  });
});

test('merkle: a proof is valid for exactly one leaf, index, size and root', () => {
  for (const tree of TREES) {
    const size = tree.leaves.length;
    tree.leaves.forEach((leaf, index) => {
      const proof = tree.proofs[index];
      const check = (changes = {}) => {
        const a = { root: tree.root, leaf, index, size, proof, ...changes };
        return verifyMerkleProof(a.root, a.leaf, a.index, a.size, a.proof);
      };
      assert.equal(check(), true);
      // Every other position and every other size, with the same path.
      for (let other = 0; other < size + 2; other++) {
        if (other !== index) assert.equal(check({ index: other }), false, `index ${other} for ${index} of ${size}`);
      }
      for (let other = 1; other <= 2 * size + 2; other++) {
        if (other !== size) assert.equal(check({ size: other }), false, `size ${other} for ${index} of ${size}`);
      }
      const changedLeaf = Uint8Array.from(leaf);
      changedLeaf[0] ^= 1;
      assert.equal(check({ leaf: changedLeaf }), false);
      assert.equal(check({ leaf: new Uint8Array([...leaf, 0]) }), false);
      const changedRoot = Uint8Array.from(tree.root);
      changedRoot[31] ^= 1;
      assert.equal(check({ root: changedRoot }), false);
      proof.forEach((sibling, level) => {
        const changed = Uint8Array.from(sibling);
        changed[0] ^= 1;
        assert.equal(check({ proof: proof.map((node, i) => (i === level ? changed : node)) }), false);
      });
      if (proof.length > 0) {
        assert.equal(check({ proof: proof.slice(1) }), false);
        assert.equal(check({ proof: proof.slice(0, -1) }), false);
      }
      if (proof.length > 1) assert.equal(check({ proof: [...proof].reverse() }), toHex(proof[0]) === toHex(proof[proof.length - 1]) && false);
      assert.equal(check({ proof: [...proof, tree.root] }), false);
    });
  }
});

test('merkle: a leaf cannot pass as an interior node, nor an interior node as a leaf', () => {
  const tree = TREES.find((item) => item.leaves.length === 4);
  const [a, b, c, d] = tree.leaves.map(leafHash);
  const left = nodeHash(a, b);
  const right = nodeHash(c, d);
  // The two-leaf "tree" whose leaves are the interior nodes of the real one has another root.
  assert.notEqual(toHex(merkleRoot([left, right])), toHex(tree.root));
  // An interior node presented as the leaf at index 0 of a two-leaf tree.
  assert.equal(verifyMerkleProof(tree.root, left, 0, 2, [right]), false);
  const concatenated = new Uint8Array([...a, ...b]);
  assert.equal(verifyMerkleProof(tree.root, concatenated, 0, 2, [right]), false);
  // The size is sealed into the root: the same path does not prove a place in a larger tree.
  const five = TREES.find((item) => item.leaves.length === 5);
  const eight = TREES.find((item) => item.leaves.length === 8);
  assert.equal(five.proofs[0].length, eight.proofs[0].length);
  for (const size of [6, 7, 8]) assert.equal(verifyMerkleProof(five.root, five.leaves[0], 0, size, five.proofs[0]), false);
});

test('merkle: malformed arguments give false, never an exception', () => {
  const tree = TREES.find((item) => item.leaves.length === 5);
  const [root, leaf, proof] = [tree.root, tree.leaves[2], tree.proofs[2]];
  assert.equal(verifyMerkleProof(root, leaf, 2, 5, proof), true);
  for (const bad of [toHex(root), root.subarray(1), null, undefined, Array.from(root)]) {
    assert.equal(verifyMerkleProof(bad, leaf, 2, 5, proof), false);
  }
  for (const bad of [toHex(leaf), null, Array.from(leaf)]) assert.equal(verifyMerkleProof(root, bad, 2, 5, proof), false);
  for (const bad of [-1, 5, 2.5, '2', 2n, true, null, Number.NaN]) assert.equal(verifyMerkleProof(root, leaf, bad, 5, proof), false);
  for (const bad of [0, -5, 5.5, '5', 5n, null, MAX_LEAVES + 1, Number.POSITIVE_INFINITY]) {
    assert.equal(verifyMerkleProof(root, leaf, 2, bad, proof), false);
  }
  for (const bad of [null, 'proof', proof.map(toHex), [...proof.slice(0, -1), proof[0].subarray(1)], [...proof.slice(0, -1), null], new Set(proof)]) {
    assert.equal(verifyMerkleProof(root, leaf, 2, 5, bad), false);
  }
  assert.equal(verifyMerkleProof(EMPTY_ROOT, new Uint8Array(0), 0, 0, []), false); // nothing is in the empty tree
  assert.equal(verifyMerkleProof(root, leaf, 2, MAX_LEAVES, proof), false);
  assert.throws(() => leafHash('leaf'), (error) => error instanceof CryptoError);
  assert.throws(() => nodeHash(root, root.subarray(1)), (error) => error instanceof CryptoError);
  assert.throws(() => merkleRoot('leaves'), (error) => error instanceof CryptoError);
  assert.throws(() => merkleProof(tree.leaves, 5), (error) => error instanceof CryptoError);
  assert.throws(() => merkleProof(tree.leaves, -1), (error) => error instanceof CryptoError);
});

test('merkle: a single-leaf tree and equal leaves', () => {
  const one = TREES.find((item) => item.leaves.length === 1);
  assert.deepEqual(one.proofs[0], []);
  assert.equal(verifyMerkleProof(one.root, one.leaves[0], 0, 1, []), true);
  assert.notEqual(toHex(one.root), toHex(leafHash(one.leaves[0]))); // the root is sealed, not the bare leaf hash
  const leaf = one.leaves[0];
  const twins = [leaf, leaf, leaf];
  const root = merkleRoot(twins);
  for (let index = 0; index < 3; index++) {
    assert.equal(verifyMerkleProof(root, leaf, index, 3, merkleProof(twins, index)), true);
  }
  assert.notEqual(toHex(merkleRoot([leaf, leaf])), toHex(root));
});
