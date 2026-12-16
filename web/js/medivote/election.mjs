// The election definition: decode it, validate it, compute its id.
//
// A port of medivote/protocol/election.py.  The election id is a tagged hash
// of the whole definition, so a page that recomputes the id from the
// definition a node sent, and compares it with the id the voter typed, knows
// that it holds exactly the election the voter meant: candidates, rule,
// trustees, chain and all.
//
// Rules (`validate` throws ValidationError naming the first one broken; they
// are the Python rules, in the Python order):
//
// * `chain_id` matches ^[a-z0-9][a-z0-9-]{0,31}$;
// * `title` is 1 to 200 characters of clean text;
// * 2 to 64 candidates with distinct names, each 1 to 100 characters of clean
//   text;
// * `ballot_mode` is one of BALLOT_MODES, `tally_rule` one of RULES,
//   `allow_truncation` a boolean;
// * mode `pairwise` allows at most 10 candidates, no truncation, and no rule
//   that needs the rankings;
// * 0 <= opens_at_ms < closes_at_ms <= 2**53 - 1;
// * `registrar` is a 32-byte Ed25519 key that is not of small order;
// * 1 to 32 trustees with distinct signing keys and distinct transport keys,
//   1 <= threshold <= number of trustees;
// * 2 <= ring_size <= 256; `nonce` is exactly 16 bytes.
//
// Differences from Python that follow from the language:
//
// * Lengths are counted in code points, as Python counts them, not in UTF-16
//   units.
// * JavaScript has one number type: the number 3.0 is the integer 3 here.
//   The canonical decoder already refuses the bytes `3.0`.
// * Names are compared as exact strings (no Unicode normalisation), as in
//   Python: two names that merely look alike (other normalisation forms,
//   look-alike letters of another script) count as distinct.  The one
//   exception, also as in Python: two candidate names that differ only in
//   the invisible characters clean text allows inside a string (zero width
//   joiner and non-joiner, variation selectors) are twins, and refused.

import { MAX_SAFE_INT, fromHex, hasExactKeys, hashObj, toHex } from './codec.mjs';
import { CryptoError, EncodingError, MediVoteError } from './errors.mjs';
import { Point } from './group.mjs';
import { isBytes } from './hash.mjs';

/** A value is well formed but breaks a protocol rule (medivote.errors.ValidationError). */
export class ValidationError extends MediVoteError {}

export const MODE_ENCRYPTED_RANKING = 'encrypted_ranking';
export const MODE_PAIRWISE = 'pairwise';
export const BALLOT_MODES = Object.freeze([MODE_ENCRYPTED_RANKING, MODE_PAIRWISE]);
export const MAX_PAIRWISE_CANDIDATES = 10;

// medivote.tally: the rule names and the bounds on candidates.
export const RULES = Object.freeze([
  'condorcet_irv',
  'irv',
  'ranked_pairs',
  'schulze',
  'minimax',
  'copeland',
  'borda',
]);
export const RANKING_ONLY_RULES = Object.freeze(['condorcet_irv', 'irv']);
export const DEFAULT_TALLY_RULE = 'condorcet_irv';
export const MIN_CANDIDATES = 2;
export const MAX_CANDIDATES = 64;

export const MAX_TITLE_CHARS = 200;
export const MAX_NAME_CHARS = 100;
export const MIN_TRUSTEES = 1;
export const MAX_TRUSTEES = 32;
export const MIN_RING_SIZE = 2;
export const MAX_RING_SIZE = 256;
export const NONCE_BYTES = 16;
export const ELECTION_ID_BYTES = 32;
export const PUBLIC_KEY_BYTES = 32;
export const MAX_TIME_MS = MAX_SAFE_INT;

const TAG_ELECTION_ID = 'medivote/election/id';
const CHAIN_ID_RE = /^[a-z0-9][a-z0-9-]{0,31}$/;
const TRUSTEE_KEYS = ['name', 'sign_key', 'transport_key'];
const CONFIG_KEYS = [
  'allow_truncation',
  'ballot_mode',
  'candidates',
  'chain_id',
  'closes_at_ms',
  'nonce',
  'opens_at_ms',
  'registrar',
  'ring_size',
  'tally_rule',
  'threshold',
  'title',
  'trustees',
];

// Characters a clean string may not contain anywhere, besides the control
// ranges and surrogates tested by range in forbidden().
const FORMAT_CONTROLS = new Set([
  0x061c, 0x200b, 0x200e, 0x200f, 0x2028, 0x2029, 0x202a, 0x202b, 0x202c, 0x202d, 0x202e, 0x2060,
  0x2066, 0x2067, 0x2068, 0x2069, 0xfeff,
]);
// Further code points that show nothing (or a blank) on screen and have no
// place in a title or a name.  Inclusive ranges, the same fixed list as
// _INVISIBLE_RANGES in medivote/protocol/election.py: validity must not
// depend on the Unicode tables of the browser.
const INVISIBLE_RANGES = [
  [0x00ad, 0x00ad], // soft hyphen
  [0x034f, 0x034f], // combining grapheme joiner
  [0x115f, 0x1160], // Hangul choseong and jungseong fillers
  [0x17b4, 0x17b5], // Khmer inherent vowels
  [0x180b, 0x180f], // Mongolian free variation selectors and vowel separator
  [0x2061, 0x2064], // invisible function application, times, separator, plus
  [0x206a, 0x206f], // deprecated formatting controls
  [0x3164, 0x3164], // Hangul filler
  [0xfdd0, 0xfdef], // noncharacters
  [0xffa0, 0xffa0], // halfwidth Hangul filler
  [0xfff0, 0xfffb], // unassigned specials and interlinear annotation controls
  [0x1bca0, 0x1bca3], // shorthand format controls
  [0x1d173, 0x1d17a], // musical formatting controls
  [0xe0000, 0xe0fff], // tag characters and the variation selector supplement
];
// Invisible characters that ordinary text needs between visible ones (zero
// width non-joiner and joiner, the variation selectors U+FE00-U+FE0F):
// allowed inside a string, never first, a joiner never last, and ignored
// when candidate names are compared.
const JOINERS = new Set([0x200c, 0x200d]);
const isVariationSelector = (codePoint) => codePoint >= 0xfe00 && codePoint <= 0xfe0f;
const ignoredInComparison = (codePoint) => JOINERS.has(codePoint) || isVariationSelector(codePoint);
// Space characters a clean string may not start or end with (U+2800, the
// blank Braille pattern, counts as one).
const SPACES = new Set([
  0x0020, 0x00a0, 0x1680, 0x2000, 0x2001, 0x2002, 0x2003, 0x2004, 0x2005, 0x2006, 0x2007, 0x2008,
  0x2009, 0x200a, 0x202f, 0x205f, 0x2800, 0x3000,
]);

function isInt(value, low, high) {
  return Number.isSafeInteger(value) && low <= value && value <= high;
}

function forbidden(codePoint) {
  return (
    codePoint < 0x20 ||
    (codePoint >= 0x7f && codePoint <= 0x9f) ||
    (codePoint >= 0xd800 && codePoint <= 0xdfff) ||
    FORMAT_CONTROLS.has(codePoint) ||
    (codePoint & 0xfffe) === 0xfffe || // U+FFFE, U+FFFF and their like in every plane
    INVISIBLE_RANGES.some(([low, high]) => low <= codePoint && codePoint <= high)
  );
}

/**
 * `name` without the invisible characters clean text allows inside a string.
 * Two candidate names with the same key look the same to a voter, and an
 * election may not have both.
 */
export function comparisonKey(name) {
  if (typeof name !== 'string') throw new ValidationError('a name must be a string');
  return codePoints(name)
    .filter((codePoint) => !ignoredInComparison(codePoint))
    .map((codePoint) => String.fromCodePoint(codePoint))
    .join('');
}

/** The code points of a string; a lone surrogate comes out as itself (and is forbidden). */
function codePoints(text) {
  const out = [];
  for (const char of text) out.push(char.codePointAt(0));
  return out;
}

/** True iff `value` is clean text of `minChars` to `maxChars` code points. */
export function isCleanText(value, minChars, maxChars) {
  try {
    checkText(value, 'text', minChars, maxChars);
    return true;
  } catch (error) {
    if (error instanceof ValidationError) return false;
    throw error;
  }
}

function checkText(value, what, minChars, maxChars) {
  if (typeof value !== 'string') throw new ValidationError(`${what} must be a string`);
  // A string of more than 2 * maxChars UTF-16 units has more than maxChars
  // code points: refuse it before walking it.
  const points = value.length > 2 * maxChars ? null : codePoints(value);
  if (points === null || points.length < minChars || points.length > maxChars) {
    if (value === '') throw new ValidationError(`${what} must not be empty`);
    throw new ValidationError(`${what} must be at most ${maxChars} characters`);
  }
  if (points.some(forbidden)) {
    throw new ValidationError(`${what} contains a control or invisible character`);
  }
  if (points.length && (SPACES.has(points[0]) || SPACES.has(points[points.length - 1]))) {
    throw new ValidationError(`${what} must not start or end with white space`);
  }
  if (points.length && (ignoredInComparison(points[0]) || JOINERS.has(points[points.length - 1]))) {
    throw new ValidationError(`${what} must not start or end with an invisible character`);
  }
}

/** True iff `value` is a valid chain id. */
export function isChainId(value) {
  return typeof value === 'string' && CHAIN_ID_RE.test(value);
}

/** Return `value` if it has the form of an election id (32 bytes), else throw. */
export function checkElectionId(value) {
  if (!isBytes(value) || value.length !== ELECTION_ID_BYTES) {
    throw new ValidationError(`an election id is exactly ${ELECTION_ID_BYTES} bytes`);
  }
  return value;
}

/** True iff `rule` cannot be computed from a pairwise matrix alone. */
export function ruleNeedsRankings(rule) {
  if (typeof rule !== 'string' || !RULES.includes(rule)) throw new ValidationError('unknown tally rule');
  return RANKING_ONLY_RULES.includes(rule);
}

// -- small-order Ed25519 keys ------------------------------------------------------
//
// For a "public key" that is one of the eight points of small order anyone
// can produce signatures that verify.  The node refuses such a key as a
// registrar or trustee, so a definition that names one is not a valid
// election and has no id.  The five y coordinates are derived when the module
// loads, as medivote/crypto/sigs.py derives them.

const ED_P = 2n ** 255n - 19n;

function edMod(a) {
  const r = a % ED_P;
  return r < 0n ? r + ED_P : r;
}

function edPow(base, exponent) {
  let result = 1n;
  let b = edMod(base);
  let e = exponent;
  while (e > 0n) {
    if (e & 1n) result = (result * b) % ED_P;
    b = (b * b) % ED_P;
    e >>= 1n;
  }
  return result;
}

const edInv = (a) => edPow(a, ED_P - 2n);
const ED_D = edMod(-121665n * edInv(121666n));

function edSqrt(a) {
  const value = edMod(a);
  let x = edPow(value, (ED_P + 3n) / 8n);
  if (edMod(x * x - value) !== 0n) x = (x * edPow(2n, (ED_P - 1n) / 4n)) % ED_P;
  return edMod(x * x - value) !== 0n ? null : x;
}

function smallOrderYs() {
  const root = edSqrt(1n + ED_D);
  if (root === null) throw new Error('1 + d is a square on Edwards25519');
  const ys = new Set([0n, 1n, ED_P - 1n]);
  for (const ySquared of [(root - 1n) * edInv(ED_D), (-root - 1n) * edInv(ED_D)]) {
    const y = edSqrt(ySquared);
    if (y !== null) {
      ys.add(y);
      ys.add(ED_P - y);
    }
  }
  if (ys.size !== 5) throw new Error('Edwards25519 has exactly five small-order y coordinates');
  return ys;
}

const ED_SMALL_ORDER_Y = smallOrderYs();

/** True iff `publicKey` is a 32-byte Ed25519 key of small order, for which anyone can sign. */
export function isWeakPublicKey(publicKey) {
  if (!isBytes(publicKey) || publicKey.length !== PUBLIC_KEY_BYTES) return false;
  let y = 0n;
  for (let i = PUBLIC_KEY_BYTES - 1; i >= 0; i--) y = (y << 8n) | BigInt(publicKey[i]); // little endian
  y &= (1n << 255n) - 1n;
  return ED_SMALL_ORDER_Y.has(y % ED_P);
}

function checkRoleKey(key, what) {
  if (!isBytes(key) || key.length !== PUBLIC_KEY_BYTES) {
    throw new ValidationError(`${what} must be a ${PUBLIC_KEY_BYTES}-byte Ed25519 public key`);
  }
  if (isWeakPublicKey(key)) {
    throw new ValidationError(`${what} is a small-order point: anyone could sign for it`);
  }
}

// -- trustees ------------------------------------------------------------------------

/** One trustee: a label, an Ed25519 signing key and a secp256k1 transport key.  Immutable. */
export class TrusteeInfo {
  constructor(name, signKey, transportKey) {
    this.name = name;
    this.signKey = isBytes(signKey) ? Uint8Array.from(signKey) : signKey;
    this.transportKey = transportKey;
    Object.freeze(this);
  }

  /** Throw ValidationError unless this is an acceptable trustee (the name may be empty). */
  validate() {
    checkText(this.name, 'trustee name', 0, MAX_NAME_CHARS);
    checkRoleKey(this.signKey, 'trustee signing key');
    if (!Point.isPoint(this.transportKey) || this.transportKey.isInfinity) {
      throw new ValidationError('trustee transport key must be a group element other than infinity');
    }
  }

  /** `{"name": str, "sign_key": hex64, "transport_key": hex66}`. */
  toObj() {
    this.validate();
    return {
      name: this.name,
      sign_key: toHex(this.signKey),
      transport_key: this.transportKey.toHex(),
    };
  }

  /** Strict decoding; throws ValidationError for anything malformed. */
  static fromObj(obj) {
    if (!hasExactKeys(obj, TRUSTEE_KEYS)) throw new ValidationError('malformed trustee');
    let trustee;
    try {
      trustee = new TrusteeInfo(
        obj.name,
        fromHex(obj.sign_key, PUBLIC_KEY_BYTES),
        Point.fromHex(obj.transport_key),
      );
    } catch (error) {
      if (error instanceof EncodingError || error instanceof CryptoError) {
        throw new ValidationError(`malformed trustee: ${error.message}`);
      }
      throw error;
    }
    trustee.validate();
    return trustee;
  }
}

// -- the definition ---------------------------------------------------------------------

/**
 * The complete, immutable definition of one election.
 *
 * `new ElectionConfig({chainId, title, candidates, ballotMode, tallyRule,
 * allowTruncation, opensAtMs, closesAtMs, registrar, trustees, threshold,
 * ringSize, nonce})`.  Constructing one does not validate it; `validate`,
 * `toObj`, `fromObj` and `electionId` do.  Arrays are copied and frozen and
 * byte strings are copied.
 */
export class ElectionConfig {
  constructor(fields) {
    const f = fields ?? {};
    this.chainId = f.chainId;
    this.title = f.title;
    this.candidates = Array.isArray(f.candidates) ? Object.freeze(Array.from(f.candidates)) : f.candidates;
    this.ballotMode = f.ballotMode;
    this.tallyRule = f.tallyRule;
    this.allowTruncation = f.allowTruncation;
    this.opensAtMs = f.opensAtMs;
    this.closesAtMs = f.closesAtMs;
    this.registrar = isBytes(f.registrar) ? Uint8Array.from(f.registrar) : f.registrar;
    this.trustees = Array.isArray(f.trustees) ? Object.freeze(Array.from(f.trustees)) : f.trustees;
    this.threshold = f.threshold;
    this.ringSize = f.ringSize;
    this.nonce = isBytes(f.nonce) ? Uint8Array.from(f.nonce) : f.nonce;
    Object.freeze(this);
  }

  /** Throw ValidationError naming the first rule this definition breaks. */
  validate() {
    if (!isChainId(this.chainId)) {
      throw new ValidationError('chain_id must match ^[a-z0-9][a-z0-9-]{0,31}$');
    }
    checkText(this.title, 'title', 1, MAX_TITLE_CHARS);

    const candidates = this.candidates;
    if (!Array.isArray(candidates)) throw new ValidationError('candidates must be an array of names');
    if (candidates.length < MIN_CANDIDATES || candidates.length > MAX_CANDIDATES) {
      throw new ValidationError(
        `an election has between ${MIN_CANDIDATES} and ${MAX_CANDIDATES} candidates`,
      );
    }
    for (const name of candidates) checkText(name, 'candidate name', 1, MAX_NAME_CHARS);
    if (new Set(candidates).size !== candidates.length) {
      throw new ValidationError('candidate names must be distinct');
    }
    if (new Set(candidates.map(comparisonKey)).size !== candidates.length) {
      throw new ValidationError(
        'candidate names must be distinct: two differ only in invisible characters',
      );
    }

    if (typeof this.ballotMode !== 'string' || !BALLOT_MODES.includes(this.ballotMode)) {
      throw new ValidationError('unknown ballot mode');
    }
    if (typeof this.tallyRule !== 'string' || !RULES.includes(this.tallyRule)) {
      throw new ValidationError('unknown tally rule');
    }
    if (typeof this.allowTruncation !== 'boolean') {
      throw new ValidationError('allow_truncation must be true or false');
    }
    if (this.ballotMode === MODE_PAIRWISE) {
      if (candidates.length > MAX_PAIRWISE_CANDIDATES) {
        throw new ValidationError(`pairwise mode allows at most ${MAX_PAIRWISE_CANDIDATES} candidates`);
      }
      if (this.allowTruncation) {
        throw new ValidationError('pairwise mode does not allow truncated rankings');
      }
      if (ruleNeedsRankings(this.tallyRule)) {
        throw new ValidationError(
          `the ${this.tallyRule} rule needs the rankings: use encrypted_ranking mode`,
        );
      }
    }

    if (!isInt(this.opensAtMs, 0, MAX_TIME_MS)) {
      throw new ValidationError('opens_at_ms must be an integer in [0, 2**53 - 1]');
    }
    if (!isInt(this.closesAtMs, 0, MAX_TIME_MS)) {
      throw new ValidationError('closes_at_ms must be an integer in [0, 2**53 - 1]');
    }
    if (this.opensAtMs >= this.closesAtMs) {
      throw new ValidationError('the election must open before it closes');
    }

    checkRoleKey(this.registrar, 'registrar key');

    const trustees = this.trustees;
    if (!Array.isArray(trustees)) throw new ValidationError('trustees must be an array of TrusteeInfo');
    if (trustees.length < MIN_TRUSTEES || trustees.length > MAX_TRUSTEES) {
      throw new ValidationError(`an election has between ${MIN_TRUSTEES} and ${MAX_TRUSTEES} trustees`);
    }
    for (const trustee of trustees) {
      if (!(trustee instanceof TrusteeInfo)) {
        throw new ValidationError('trustees must be an array of TrusteeInfo');
      }
      trustee.validate();
    }
    if (new Set(trustees.map((trustee) => toHex(trustee.signKey))).size !== trustees.length) {
      throw new ValidationError('trustee signing keys must be distinct');
    }
    if (new Set(trustees.map((trustee) => trustee.transportKey.toHex())).size !== trustees.length) {
      throw new ValidationError('trustee transport keys must be distinct');
    }
    if (!isInt(this.threshold, 1, trustees.length)) {
      throw new ValidationError('threshold must be between 1 and the number of trustees');
    }

    if (!isInt(this.ringSize, MIN_RING_SIZE, MAX_RING_SIZE)) {
      throw new ValidationError(`ring_size must be between ${MIN_RING_SIZE} and ${MAX_RING_SIZE}`);
    }
    if (!isBytes(this.nonce) || this.nonce.length !== NONCE_BYTES) {
      throw new ValidationError(`nonce must be exactly ${NONCE_BYTES} bytes`);
    }
  }

  /** The canonical-JSON-safe form.  Throws ValidationError if the definition is invalid. */
  toObj() {
    this.validate();
    return {
      allow_truncation: this.allowTruncation,
      ballot_mode: this.ballotMode,
      candidates: Array.from(this.candidates),
      chain_id: this.chainId,
      closes_at_ms: this.closesAtMs,
      nonce: toHex(this.nonce),
      opens_at_ms: this.opensAtMs,
      registrar: toHex(this.registrar),
      ring_size: this.ringSize,
      tally_rule: this.tallyRule,
      threshold: this.threshold,
      title: this.title,
      trustees: this.trustees.map((trustee) => trustee.toObj()),
    };
  }

  /**
   * Strict decoding and validation: the exact key set and exact types, and
   * ValidationError for anything else, including a definition that decodes
   * but breaks a rule.
   */
  static fromObj(obj) {
    if (!hasExactKeys(obj, CONFIG_KEYS)) throw new ValidationError('malformed election definition');
    const candidates = obj.candidates;
    if (!Array.isArray(candidates) || candidates.length > MAX_CANDIDATES) {
      throw new ValidationError('candidates must be a list of at most 64 names');
    }
    const trustees = obj.trustees;
    if (!Array.isArray(trustees) || trustees.length > MAX_TRUSTEES) {
      throw new ValidationError('trustees must be a list of at most 32 trustees');
    }
    let registrar;
    let nonce;
    try {
      registrar = fromHex(obj.registrar, PUBLIC_KEY_BYTES);
      nonce = fromHex(obj.nonce, NONCE_BYTES);
    } catch (error) {
      if (error instanceof EncodingError) {
        throw new ValidationError(`malformed election definition: ${error.message}`);
      }
      throw error;
    }
    const config = new ElectionConfig({
      chainId: obj.chain_id,
      title: obj.title,
      candidates,
      ballotMode: obj.ballot_mode,
      tallyRule: obj.tally_rule,
      allowTruncation: obj.allow_truncation,
      opensAtMs: obj.opens_at_ms,
      closesAtMs: obj.closes_at_ms,
      registrar,
      trustees: trustees.map((item) => TrusteeInfo.fromObj(item)),
      threshold: obj.threshold,
      ringSize: obj.ring_size,
      nonce,
    });
    config.validate();
    return config;
  }

  /**
   * 32 bytes identifying this exact definition:
   * `hashObj("medivote/election/id", toObj())`.  Throws ValidationError for
   * an invalid definition: only a valid election has an id.  Computed afresh
   * on every read (a Uint8Array field cannot be frozen, so nothing is cached).
   */
  get electionId() {
    return hashObj(TAG_ELECTION_ID, this.toObj());
  }

  get nCandidates() {
    return this.candidates.length;
  }
}
