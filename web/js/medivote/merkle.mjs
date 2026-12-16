// Merkle inclusion proofs, as medivote/crypto/merkle.py makes them.
//
// The tree shape is the one from RFC 6962 section 2.1: a list of `n > 1`
// leaves is split at `k`, the largest power of two strictly less than `n`.
// Three things differ from the RFC, as in the Python module:
//
// * hashes are `taggedHash` with separate tags for leaves, interior nodes and
//   roots, so a leaf can never be read as an interior node;
// * the root commits to the number of leaves,
//   `root = H_root(n as 8 bytes || top)`, so a proof is valid for exactly one
//   `(index, size)`;
// * the empty list has its own tagged root.
//
// What a proof proves: if `verifyMerkleProof(root, leaf, index, size, proof)`
// is true then, unless SHA-256 is broken, `leaf` is the element at position
// `index` of the one list of `size` elements whose root is `root`.  It says
// nothing about where `root` came from: a page that checks a ballot's
// inclusion against a block's `tx_root` still trusts whoever gave it the
// block, unless it also checks the block's commit certificate.

import { taggedHash } from './codec.mjs';
import { CryptoError } from './errors.mjs';
import { bytesEqual, isBytes } from './hash.mjs';

export const HASH_BYTES = 32;
export const MAX_LEAVES = 2 ** 32;

const TAG_LEAF = 'medivote/merkle/leaf';
const TAG_NODE = 'medivote/merkle/node';
const TAG_ROOT = 'medivote/merkle/root';
const TAG_EMPTY = 'medivote/merkle/empty';

/** Hash of one leaf.  `data` is the leaf's content, not a hash of it. */
export function leafHash(data) {
  if (!isBytes(data)) throw new CryptoError('a Merkle leaf must be bytes');
  return taggedHash(TAG_LEAF, data);
}

/** Hash of an interior node from the hashes of its two children. */
export function nodeHash(left, right) {
  for (const child of [left, right]) {
    if (!isBytes(child) || child.length !== HASH_BYTES) {
      throw new CryptoError('a Merkle node has two 32-byte children');
    }
  }
  return taggedHash(TAG_NODE, left, right);
}

function seal(size, top) {
  const prefix = new Uint8Array(8);
  const view = new DataView(prefix.buffer);
  view.setUint32(0, Math.floor(size / 4294967296));
  view.setUint32(4, size % 4294967296);
  return taggedHash(TAG_ROOT, prefix, top);
}

/** Root of the empty list. */
export const EMPTY_ROOT = seal(0, taggedHash(TAG_EMPTY));

/** Largest power of two strictly less than `size` (`size >= 2`). */
function split(size) {
  let k = 1;
  while (k * 2 < size) k *= 2;
  return k;
}

function subtree(hashes, lo, hi) {
  if (hi - lo === 1) return hashes[lo];
  const mid = lo + split(hi - lo);
  return nodeHash(subtree(hashes, lo, mid), subtree(hashes, mid, hi));
}

/** Root of the tree over `leaves` (an Array of Uint8Arrays) in the given order. */
export function merkleRoot(leaves) {
  if (!Array.isArray(leaves)) throw new CryptoError('Merkle leaves must be an array of byte strings');
  const hashes = leaves.map(leafHash);
  if (hashes.length === 0) return Uint8Array.from(EMPTY_ROOT);
  return seal(hashes.length, subtree(hashes, 0, hashes.length));
}

/** Audit path for `leaves[index]`: sibling hashes from the leaf up to the top. */
export function merkleProof(leaves, index) {
  if (!Array.isArray(leaves)) throw new CryptoError('Merkle leaves must be an array of byte strings');
  const hashes = leaves.map(leafHash);
  if (!Number.isSafeInteger(index) || index < 0 || index >= hashes.length) {
    throw new CryptoError('Merkle leaf index out of range');
  }
  const path = [];
  let lo = 0;
  let hi = hashes.length;
  while (hi - lo > 1) {
    const mid = lo + split(hi - lo);
    if (index < mid) {
      path.push(subtree(hashes, mid, hi));
      hi = mid;
    } else {
      path.push(subtree(hashes, lo, mid));
      lo = mid;
    }
  }
  return path.reverse();
}

/**
 * True iff `proof` shows `leaf` at position `index` of a `size`-leaf tree
 * with `root`.  `proof` is an Array of 32-byte Uint8Arrays, from the leaf's
 * sibling up.  Returns `false` for anything else, including malformed
 * arguments; never throws.
 */
export function verifyMerkleProof(root, leaf, index, size, proof) {
  if (!isBytes(root) || root.length !== HASH_BYTES) return false;
  if (!isBytes(leaf)) return false;
  if (!Number.isSafeInteger(index) || !Number.isSafeInteger(size)) return false;
  if (index < 0 || index >= size || size > MAX_LEAVES) return false;
  if (!Array.isArray(proof)) return false;
  // Which side we are on at every level, from the top down.  The shape is
  // fixed by (index, size) alone, so the proof cannot choose its own path.
  const weAreLeft = [];
  let position = index;
  let width = size;
  while (width > 1) {
    const k = split(width);
    if (position < k) {
      weAreLeft.push(true);
      width = k;
    } else {
      weAreLeft.push(false);
      position -= k;
      width -= k;
    }
  }
  if (proof.length !== weAreLeft.length) return false;
  for (let i = 0; i < proof.length; i++) {
    if (!isBytes(proof[i]) || proof[i].length !== HASH_BYTES) return false;
  }
  let current = leafHash(leaf);
  for (let level = 0; level < proof.length; level++) {
    const isLeft = weAreLeft[weAreLeft.length - 1 - level];
    current = isLeft ? nodeHash(current, proof[level]) : nodeHash(proof[level], current);
  }
  return bytesEqual(seal(size, current), root);
}
