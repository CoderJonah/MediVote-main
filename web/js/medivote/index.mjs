// MediVote browser-side cryptography: one import for everything.
//
//     import { group, ring, kem, codec } from './medivote/index.mjs';
//
// Zero dependencies: ES modules, BigInt and Web Crypto only, so the same
// files run unchanged in a browser and in Node 22.  Each namespace is a port
// of the Python module of the same name and produces and accepts exactly the
// same bytes (see tests/vectors/crypto_v1.json and web/tests/).
//
// Conventions
// -----------
// * Bytes are `Uint8Array`; on the wire they are lower-case hex.  Use
//   `hash.utf8('text')` to turn a string into bytes.
// * Scalars, messages and allowed values are `BigInt`, never `Number`.  Sizes
//   and counts are ordinary safe integers.
// * Python `snake_case` names are `camelCase` here (`key_image` -> `keyImage`,
//   `to_obj` -> `toObj`); the keys of wire objects are unchanged.
// * Operators become methods: `p.add(q)`, `p.sub(q)`, `p.neg()`, `p.mul(k)`,
//   `p.equals(q)`; a Python tuple result is an array (`const [ct, r] = ...`).
// * Decoding (`fromObj`, `fromDict`, `fromHex`) throws; verifying returns
//   `false`.  `kem.seal`, `kem.openBox` and `kem.openWithSharedPoint` are
//   async because Web Crypto is; everything else is synchronous.
// * A voter's secret key must never leave the device.  Nothing here logs,
//   stores or transmits a secret, and no error message contains one.
// * To ask what a value is, use the check its class provides, not
//   `instanceof`: `Point.isPoint`, `SigmaProof.isSigmaProof`,
//   `Ciphertext.isCiphertext`, `RingSignature.isRingSignature`,
//   `SetMembershipProof.isSetMembershipProof`, `SealedBox.isSealedBox` and
//   `hash.isBytes`.  They are true only for an object the constructor made
//   (or a real Uint8Array); `instanceof` is also true for anything that was
//   given the right prototype, such as `Object.create(Point.prototype)`.
//   Every function in this package uses them.  They do not defend against
//   code running in the same page, which can replace any method here.
// * The arithmetic is not constant time (the same known limit as the Python
//   reference implementation); group.mjs says what that means on a voter's
//   device.

export * as codec from './codec.mjs';
export * as hash from './hash.mjs';
export * as group from './group.mjs';
export * as sigma from './sigma.mjs';
export * as elgamal from './elgamal.mjs';
export * as bitproof from './bitproof.mjs';
export * as kem from './kem.mjs';
export * from './errors.mjs';

import * as ringModule from './ring.mjs';

// The ring namespace without its test-only hook.
const { _withSources, ...ringPublic } = ringModule;
export const ring = Object.freeze(ringPublic);
