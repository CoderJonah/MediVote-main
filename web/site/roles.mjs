// The keys of the people who run an election, and the transactions they sign.
//
// An administrator creates elections and a registrar fills the list of voters.
// Both sign with Ed25519, which the browser provides (Web Crypto); the key
// files are the ones of medivote/crypto/keystore.py, read and written by the
// code the voter's key file already uses (js/medivote/keyfile.mjs).  Nothing
// here is new cryptography: it puts the existing pieces together the way
// medivote/crypto/sigs.py and medivote/chain/tx.py do.
//
// Trustees are not here.  Their work (making the election key together,
// opening the ballots) exists only in the command-line program; this page can
// make their two key files and show their progress, and nothing more.

import { canonicalBytes, taggedHash, toHex } from '../js/medivote/codec.mjs';
import { ElectionConfig, ValidationError, checkElectionId } from '../js/medivote/election.mjs';
import { CryptoError } from '../js/medivote/errors.mjs';
import { baseMul, randomBytes, randomScalar, scalarToBytes } from '../js/medivote/group.mjs';
import { concatBytes } from '../js/medivote/hash.mjs';
import { decodeKeyFile, decryptKey, encodeKeyFile, encryptKey } from '../js/medivote/keyfile.mjs';
import { RollEntry, rollDigest } from '../js/medivote/roll.mjs';
import { Tx } from '../js/medivote/tx.mjs';

/** The kinds of Ed25519 key file this page can make and use. */
export const SIGNING_KINDS = Object.freeze(['admin', 'registrar', 'trustee-sign']);
export const TRANSPORT_KIND = 'trustee-transport';
export const MAX_ROLL_ADD = 200;

const SEED_BYTES = 32;
const SIG_TAG_TX = 'medivote/sig/chain/tx';
// The fixed beginning of an Ed25519 private key in PKCS #8 (RFC 8410); the 32-byte seed follows.
const PKCS8_ED25519 = Uint8Array.from([0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20]);

const NO_ED25519 = 'This browser cannot sign with Ed25519, which organizers need. Use a current version of Chrome, Edge, Firefox or Safari, or the medivote command.';

function base64UrlBytes(text) {
  const plain = atob(text.replace(/-/g, '+').replace(/_/g, '/'));
  return Uint8Array.from(plain, (char) => char.charCodeAt(0));
}

/** An organizer's Ed25519 key.  The secret stays in private fields. */
export class RoleKey {
  #seed;
  #signer;

  constructor(kind, seed, signer, publicBytes) {
    this.kind = kind;
    this.#seed = seed;
    this.#signer = signer;
    this.publicHex = toHex(publicBytes);
    Object.freeze(this);
  }

  static async fromSeed(kind, seed) {
    if (!SIGNING_KINDS.includes(kind)) throw new CryptoError('not a kind of signing key this page uses');
    if (!(seed instanceof Uint8Array) || seed.length !== SEED_BYTES) throw new CryptoError('an Ed25519 seed is exactly 32 bytes');
    const subtle = globalThis.crypto.subtle;
    let signer;
    let jwk;
    try {
      signer = await subtle.importKey('pkcs8', concatBytes(PKCS8_ED25519, seed), { name: 'Ed25519' }, true, ['sign']);
      jwk = await subtle.exportKey('jwk', signer);
    } catch (error) {
      throw new CryptoError(NO_ED25519);
    }
    return new RoleKey(kind, Uint8Array.from(seed), signer, base64UrlBytes(jwk.x));
  }

  static async generate(kind) {
    return RoleKey.fromSeed(kind, randomBytes(SEED_BYTES));
  }

  /** The bytes of this key's file, encrypted under `password`. */
  async encrypt(password, options = {}) {
    return encodeKeyFile(await encryptKey(this.#seed, password, { ...options, kind: this.kind, public: this.publicHex }));
  }

  /** Read a key file of `kind`; anything else, and a wrong password, throws CryptoError. */
  static async decrypt(data, password, wanted, options = {}) {
    const obj = decodeKeyFile(data);
    // The kind is only a label until the file is open, but a voter's file chosen by mistake is told apart at once.
    if (obj.kind !== wanted) throw new CryptoError(`this is a key file of the kind "${obj.kind}", and this step needs one of the kind "${wanted}"`);
    const { kind, secret } = await decryptKey(obj, password, options);
    const key = await RoleKey.fromSeed(kind, secret);
    secret.fill(0);
    if (key.publicHex !== obj.public) throw new CryptoError("the key file's public key does not match its secret key");
    return key;
  }

  /** A transaction of this chain with this payload, signed. */
  async signTx(chainId, type, payload) {
    const signBytes = canonicalBytes({ chain_id: chainId, payload, signer: this.publicHex, type });
    const digest = taggedHash(SIG_TAG_TX, signBytes);
    const signature = new Uint8Array(await globalThis.crypto.subtle.sign({ name: 'Ed25519' }, this.#signer, digest));
    const signer = Uint8Array.from(this.publicHex.match(/../g), (pair) => parseInt(pair, 16));
    return new Tx(chainId, type, payload, signer, signature);
  }

  toString() {
    return `RoleKey(${this.kind}, public=${this.publicHex})`;
  }

  toJSON() {
    return { kind: this.kind, public: this.publicHex }; // never the seed
  }
}

/** A trustee's transport key (secp256k1): only made and saved here.  `{publicHex, file}`. */
export async function makeTransportKey(password, options = {}) {
  const secret = randomScalar();
  const publicHex = baseMul(secret).toHex();
  const bytes = scalarToBytes(secret);
  try {
    return { publicHex, file: encodeKeyFile(await encryptKey(bytes, password, { ...options, kind: TRANSPORT_KIND, public: publicHex })) };
  } finally {
    bytes.fill(0);
  }
}

/** `election_create`: signed by an administrator named in the genesis file. */
export function electionCreateTx(config, adminKey) {
  if (!(config instanceof ElectionConfig)) throw new ValidationError('not an election definition');
  return adminKey.signTx(config.chainId, 'election_create', { config: config.toObj() });
}

/** `roll_add`: 1 to 200 roll entries, signed by the election's registrar. */
export function rollAddTx(chainId, electionId, entries, registrarKey) {
  if (!Array.isArray(entries) || entries.length < 1 || entries.length > MAX_ROLL_ADD || !entries.every((entry) => entry instanceof RollEntry)) {
    throw new ValidationError(`a roll_add carries between 1 and ${MAX_ROLL_ADD} entries`);
  }
  return registrarKey.signTx(chainId, 'roll_add', { election_id: toHex(checkElectionId(electionId)), entries: entries.map((entry) => entry.toObj()) });
}

/** `roll_seal` for exactly these keys (points): the digest and the count are worked out here. */
export function rollSealTx(chainId, electionId, keys, registrarKey) {
  return registrarKey.signTx(chainId, 'roll_seal', { count: keys.length, digest: toHex(rollDigest(keys)), election_id: toHex(checkElectionId(electionId)) });
}
