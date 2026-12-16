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
// * The arithmetic is not constant time (the same known limit as the Python
//   reference implementation).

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
