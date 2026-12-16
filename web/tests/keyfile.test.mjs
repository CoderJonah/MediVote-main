// keyfile.mjs: scrypt against RFC 7914 and Node's own scrypt, the key file
// against the Python keystore, and the voter's key.
//
// The last two tests are the JavaScript half of the key file interop tests in
// tests/interop/test_js_ballot_interop.py (MEDIVOTE_KEYFILE_OUT and
// MEDIVOTE_KEYFILE_IN); without those variables they run on fixed data.

import assert from 'node:assert/strict';
import { scryptSync } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';

import { RankedBallot, verifyRankedBallot } from '../js/medivote/ballot.mjs';
import { canonicalBytes, fromHex, toHex } from '../js/medivote/codec.mjs';
import { ElectionConfig, ValidationError } from '../js/medivote/election.mjs';
import { CryptoError } from '../js/medivote/errors.mjs';
import { N, Point, baseMul, scalarFromHex, scalarToBytes } from '../js/medivote/group.mjs';
import {
  DECRYPT_FAILED,
  DEFAULT_MAX_DECRYPT_SCRYPT_N,
  DEFAULT_SCRYPT_N,
  KDF_TOO_COSTLY,
  KEY_KIND,
  MAX_KEYFILE_BYTES,
  VoterKey,
  claimedPublicKey,
  decodeKeyFile,
  decryptKey,
  encodeKeyFile,
  encryptKey,
  isKeyFileObject,
  scrypt,
} from '../js/medivote/keyfile.mjs';
import { PairwiseBallot, verifyPairwiseBallot } from '../js/medivote/pairwise.mjs';
import { keyImage } from '../js/medivote/ring.mjs';
import { RollEntry, assignRings, verifyPossession } from '../js/medivote/roll.mjs';
import { u, withRandom } from './helpers.mjs';

const here = dirname(fileURLToPath(import.meta.url));
const VECTORS = JSON.parse(readFileSync(join(here, '..', '..', 'tests', 'vectors', 'ballot_v1.json'), 'utf8'));

// A test password, not a secret: it protects test keys derived from public labels.
// U+2126 (ohm sign) becomes U+03A9 under NFKC, so both spellings are one password.
const PASSWORD = 'correct horse éΩ battery';
const SMALL = { scryptN: 1024 };

// Written by medivote.crypto.keystore.encrypt_key (Python) for the scalar below,
// with salt 00..0f and nonce 64..6f.
const PYTHON_FILE =
  '{"cipher":"aes-256-gcm","ct":"5135da45ebd93479c8c755b3bf37e3b466d254af54819ec6f6b308f5b757a5d283b82078bba42ffc3da5a1ae53c87255",' +
  '"kdf":"scrypt","kind":"voter","n":1024,"nonce":"6465666768696a6b6c6d6e6f","p":1,' +
  '"public":"03727422e2383ea1ab625fef24c8a004f72c37bd2157a97af3c884a898d600c543","r":8,' +
  '"salt":"000102030405060708090a0b0c0d0e0f","version":1}';
const PYTHON_SECRET = 0xe4f17d7a505e0556229bc2f7540b04b77845f37ef422474653a0476a79b59e25n;

const failsWith = (promise, message) =>
  assert.rejects(promise, (error) => {
    assert.ok(error instanceof CryptoError, `expected CryptoError, got ${error?.constructor?.name}: ${error?.message}`);
    if (message !== undefined) assert.equal(error.message, message);
    return true;
  });

// -- scrypt ---------------------------------------------------------------------------------

test('keyfile: scrypt gives the RFC 7914 test vectors', async () => {
  // RFC 7914 section 12, vectors 1 to 3 (the fourth needs 1 GiB).
  assert.equal(
    toHex(await scrypt(u(''), u(''), 16, 1, 1, 64)),
    '77d6576238657b203b19ca42c18a0497f16b4844e3074ae8dfdffa3fede21442' +
      'fcd0069ded0948f8326a753a0fc81f17e8d3e0fb2e0d3628cf35e20c38d18906',
  );
  assert.equal(
    toHex(await scrypt(u('password'), u('NaCl'), 1024, 8, 16, 64)),
    'fdbabe1c9d3472007856e7190d01e9fe7c6ad7cbc8237830e77376634b373162' +
      '2eaf30d92e22a3886ff109279d9830dac727afb94a83ee6d8360cbdfa2cc0640',
  );
  assert.equal(
    toHex(await scrypt(u('pleaseletmein'), u('SodiumChloride'), 16384, 8, 1, 64)),
    '7023bdcb3afd7348461c06cd81fd38ebfda8fbba904f8e3ea9b543f6545da1f2' +
      'd5432955613f0fcf62d49705242a9af9e61e85dc0d651e40dfcf017b45575887',
  );
});

test('keyfile: scrypt agrees with the scrypt built into Node for other parameters', async () => {
  const cases = [
    ['pw', 'salt', 2, 1, 1, 1],
    ['a longer password than one SHA-256 block: ' + 'x'.repeat(80), 's', 64, 3, 2, 33],
    ['é', 'sixteen byte salt', 1024, 8, 1, 32],
    ['p', '', 2048, 8, 1, 32],
    ['p', 'q', 256, 2, 5, 100],
  ];
  for (const [password, salt, n, r, p, length] of cases) {
    const expected = scryptSync(u(password), u(salt), length, { N: n, r, p, maxmem: 2 ** 28 });
    assert.equal(toHex(await scrypt(u(password), u(salt), n, r, p, length)), expected.toString('hex'), `n=${n} r=${r} p=${p}`);
  }
});

test('keyfile: scrypt reports progress and refuses unusable parameters', async () => {
  const seen = [];
  await scrypt(u('p'), u('s'), 8192, 8, 1, 32, (fraction) => seen.push(fraction));
  assert.ok(seen.length >= 4 && seen[seen.length - 1] === 1);
  assert.ok(seen.every((fraction, i) => fraction > 0 && fraction <= 1 && (i === 0 || fraction >= seen[i - 1])));
  for (const args of [
    ['p', u('s'), 16, 1, 1, 32],
    [u('p'), 's', 16, 1, 1, 32],
    [u('p'), u('s'), 0, 1, 1, 32],
    [u('p'), u('s'), 1, 1, 1, 32],
    [u('p'), u('s'), 24, 1, 1, 32],
    [u('p'), u('s'), 16.5, 1, 1, 32],
    [u('p'), u('s'), 2 ** 21, 1, 1, 32],
    [u('p'), u('s'), 2 ** 20, 16, 1, 32],
    [u('p'), u('s'), 16, 0, 1, 32],
    [u('p'), u('s'), 16, 1, 0, 32],
    [u('p'), u('s'), 16, 1, 1, 0],
    [u('p'), u('s'), 16, 1, 1, 32, 'not a function'],
  ]) {
    await failsWith(scrypt(...args));
  }
});

// -- the file format ---------------------------------------------------------------------------

test('keyfile: a key file written by Python opens, and the same inputs give the same bytes here', async () => {
  const data = u(PYTHON_FILE);
  const obj = decodeKeyFile(data);
  const { kind, secret } = await decryptKey(obj, PASSWORD);
  assert.equal(kind, 'voter');
  assert.equal(toHex(secret), toHex(scalarToBytes(PYTHON_SECRET)));
  // NFKC: the already-normalised spelling is the same password.
  assert.equal(toHex((await decryptKey(obj, 'correct horse éΩ battery')).secret), toHex(secret));
  const key = await VoterKey.decrypt(data, PASSWORD);
  assert.equal(key.publicHex, obj.public);
  assert.equal(claimedPublicKey(data).toHex(), obj.public);
  // With Python's salt and nonce this code writes Python's file, byte for byte.
  const fill = (array) => {
    const start = array.length === 16 ? 0 : 100;
    for (let i = 0; i < array.length; i++) array[i] = start + i;
  };
  const again = await withRandom(fill, () => new VoterKey(PYTHON_SECRET).encrypt(PASSWORD, SMALL));
  assert.equal(new TextDecoder().decode(again), PYTHON_FILE);
});

test('keyfile: round trip; a wrong password and every modified field fail the same way', async () => {
  const secret = fromHex('00ff'.repeat(20));
  const obj = await encryptKey(secret, PASSWORD, { kind: 'test kind', public: 'label ✓', ...SMALL });
  assert.ok(isKeyFileObject(obj));
  assert.deepEqual(Object.keys(obj).sort(), ['cipher', 'ct', 'kdf', 'kind', 'n', 'nonce', 'p', 'public', 'r', 'salt', 'version']);
  assert.equal(obj.n, 1024);
  assert.equal(obj.ct.length, 2 * (secret.length + 16));
  const opened = await decryptKey(obj, PASSWORD);
  assert.equal(opened.kind, 'test kind');
  assert.equal(toHex(opened.secret), toHex(secret));
  // Fresh salt and nonce every time.
  const second = await encryptKey(secret, PASSWORD, { kind: 'test kind', public: 'label ✓', ...SMALL });
  assert.notEqual(second.salt, obj.salt);
  assert.notEqual(second.nonce, obj.nonce);
  assert.notEqual(second.ct, obj.ct);

  await failsWith(decryptKey(obj, PASSWORD + ' '), DECRYPT_FAILED);
  await failsWith(decryptKey(obj, 'Correct horse éΩ battery'), DECRYPT_FAILED);
  const flip = (hex) => (hex[0] === '0' ? '1' : '0') + hex.slice(1);
  const changes = {
    ct: flip(obj.ct),
    kind: 'test kinD',
    public: 'label',
    n: 2048,
    nonce: flip(obj.nonce),
    salt: flip(obj.salt),
    // malformed rather than modified: the same answer
    version: 2,
    cipher: 'aes-128-gcm',
    kdf: 'pbkdf2',
    r: 4,
    p: 2,
  };
  for (const [field, value] of Object.entries(changes)) {
    await failsWith(decryptKey({ ...obj, [field]: value }, PASSWORD), DECRYPT_FAILED);
  }
  // the tag cut off, the last byte changed, a field missing, a field too many
  await failsWith(decryptKey({ ...obj, ct: obj.ct.slice(0, -2) }, PASSWORD), DECRYPT_FAILED);
  await failsWith(decryptKey({ ...obj, ct: obj.ct.slice(0, -1) + (obj.ct.endsWith('0') ? '1' : '0') }, PASSWORD), DECRYPT_FAILED);
  await failsWith(decryptKey({ ...obj, ct: obj.ct.slice(0, 32) }, PASSWORD), DECRYPT_FAILED);
  const { salt, ...missing } = obj;
  await failsWith(decryptKey(missing, PASSWORD), DECRYPT_FAILED);
  await failsWith(decryptKey({ ...obj, extra: 1 }, PASSWORD), DECRYPT_FAILED);
  for (const bad of [null, [], 'text', 7]) await failsWith(decryptKey(bad, PASSWORD), DECRYPT_FAILED);
  for (const n of [1000, 512, 2 ** 21, 1024.5, '1024', true]) {
    await failsWith(decryptKey({ ...obj, n }, PASSWORD), DECRYPT_FAILED);
  }
});

test('keyfile: the cost a file may demand is the caller\'s choice, checked before any work', async () => {
  const obj = await encryptKey(u('secret'), PASSWORD, { kind: 'k', scryptN: 2048 });
  await failsWith(decryptKey(obj, PASSWORD, { maxScryptN: 1024 }), KDF_TOO_COSTLY);
  assert.equal(toHex((await decryptKey(obj, PASSWORD, { maxScryptN: 2048 })).secret), toHex(u('secret')));
  // A file that asks for 1 GiB is refused at once (this would take minutes otherwise),
  // whatever the password.
  const started = Date.now();
  await failsWith(decryptKey({ ...obj, n: 2 ** 20 }, PASSWORD), KDF_TOO_COSTLY);
  await failsWith(decryptKey({ ...obj, n: 2 ** 18 }, 'wrong'), KDF_TOO_COSTLY);
  assert.ok(Date.now() - started < 1000);
  assert.equal(DEFAULT_MAX_DECRYPT_SCRYPT_N, 2 ** 17);
  assert.equal(DEFAULT_SCRYPT_N, 2 ** 15);
  for (const maxScryptN of [0, 1000, 2 ** 21, '1024']) await failsWith(decryptKey(obj, PASSWORD, { maxScryptN }));
});

test('keyfile: encryption refuses unusable secrets, labels, costs and passwords', async () => {
  const ok = { kind: 'k', ...SMALL };
  await failsWith(encryptKey(new Uint8Array(0), PASSWORD, ok));
  await failsWith(encryptKey(new Uint8Array(16385), PASSWORD, ok));
  await failsWith(encryptKey('secret', PASSWORD, ok));
  for (const kind of ['', 'k'.repeat(65), 'café', 'tab\there', undefined, 7]) {
    await failsWith(encryptKey(u('s'), PASSWORD, { ...ok, kind }));
  }
  for (const label of ['x'.repeat(1025), '\ud800', 7]) {
    await failsWith(encryptKey(u('s'), PASSWORD, { ...ok, public: label }));
  }
  // 1024 characters outside the Basic Multilingual Plane are 1024 characters, as in Python.
  assert.ok(isKeyFileObject(await encryptKey(u('s'), PASSWORD, { ...ok, public: '\u{1f600}'.repeat(1024) })));
  for (const scryptN of [512, 1000, 2 ** 21, '1024']) await failsWith(encryptKey(u('s'), PASSWORD, { kind: 'k', scryptN }));
  for (const password of ['', '\ud800', 7, null, undefined, u('bytes')]) {
    await failsWith(encryptKey(u('s'), password, ok));
    await failsWith(decryptKey(JSON.parse(PYTHON_FILE), password));
  }
});

test('keyfile: a file is canonical JSON of exactly the eleven fields, at most 64 KiB', () => {
  const obj = JSON.parse(PYTHON_FILE);
  assert.equal(toHex(encodeKeyFile(obj)), toHex(u(PYTHON_FILE)));
  assert.deepEqual(decodeKeyFile(u(PYTHON_FILE)), obj);
  const bad = [
    u(PYTHON_FILE + '\n'),
    u(' ' + PYTHON_FILE),
    u(JSON.stringify(obj, null, 1)),
    u(PYTHON_FILE.replace('"version":1', '"version":1,"x":1')),
    u(PYTHON_FILE.replace('"version":1', '"version":2')),
    u(PYTHON_FILE.replace('"kdf":"scrypt"', '"kdf":"pbkdf2"')),
    u(PYTHON_FILE.replace('"n":1024', '"n":1000')),
    u(PYTHON_FILE.replace('"salt":"00', '"salt":"0')),
    u('{}'),
    u('[]'),
    u(''),
    new Uint8Array(MAX_KEYFILE_BYTES + 1),
    PYTHON_FILE,
  ];
  for (const data of bad) {
    assert.throws(() => decodeKeyFile(data), (error) => error instanceof CryptoError);
    assert.equal(claimedPublicKey(data), null);
  }
  assert.throws(() => encodeKeyFile({ ...obj, version: 2 }), (error) => error instanceof CryptoError);
});

// -- the voter's key -----------------------------------------------------------------------------

test('keyfile: a voter key registers, names its key image and never shows its secret', () => {
  const fixture = VECTORS.deterministic.elections.fixtures[0];
  const electionId = fromHex(fixture.election_id);
  const secret = scalarFromHex(fixture.voter_secrets[0]);
  const key = new VoterKey(secret);
  assert.equal(key.publicHex, fixture.roll[0]);
  assert.ok(key.keyImage(electionId).equals(keyImage(secret, electionId)));
  const entry = key.registration(electionId);
  assert.ok(entry instanceof RollEntry);
  assert.ok(verifyPossession(entry.public, entry.proof, electionId));
  assert.equal(verifyPossession(entry.public, entry.proof, fromHex('11'.repeat(32))), false);
  const line = key.registrationLine(electionId);
  assert.equal(line, new TextDecoder().decode(canonicalBytes(JSON.parse(line))));
  const decoded = RollEntry.fromObj(JSON.parse(line));
  assert.ok(decoded.public.equals(key.publicKey) && verifyPossession(decoded.public, decoded.proof, electionId));
  assert.throws(() => key.registration(fromHex('11'.repeat(31))), (error) => error instanceof ValidationError);
  assert.throws(() => key.keyImage('x'), (error) => error instanceof ValidationError);

  // Nothing that turns the key into text or lists its fields shows the secret.
  const secretHex = fixture.voter_secrets[0];
  const secretDecimal = secret.toString();
  for (const text of [String(key), JSON.stringify(key), JSON.stringify(Object.entries(key)), `${key}`]) {
    assert.ok(!text.includes(secretHex) && !text.includes(secretDecimal));
  }
  assert.deepEqual(Object.keys(key), ['publicKey']);
  assert.equal(key.secret, undefined);
  assert.ok(Object.isFrozen(key));

  for (const bad of [0n, N, -1n, 5, '5', null, undefined]) {
    assert.throws(() => new VoterKey(bad), (error) => error instanceof CryptoError);
  }
  const a = VoterKey.generate();
  const b = VoterKey.generate();
  assert.notEqual(a.publicHex, b.publicHex);
  assert.ok(Point.fromHex(a.publicHex).equals(a.publicKey));
});

test('keyfile: a voter key survives its file; other kinds and mismatched labels are refused', async () => {
  const key = VoterKey.generate();
  const data = await key.encrypt(PASSWORD, SMALL);
  const obj = decodeKeyFile(data);
  assert.equal(obj.kind, KEY_KIND);
  assert.equal(obj.public, key.publicHex);
  assert.equal((await VoterKey.decrypt(data, PASSWORD)).publicHex, key.publicHex);
  await failsWith(VoterKey.decrypt(data, 'another password'), DECRYPT_FAILED);
  await failsWith(VoterKey.decrypt(u('{}'), PASSWORD));

  const secret = scalarToBytes(PYTHON_SECRET);
  const publicHex = baseMul(PYTHON_SECRET).toHex();
  const other = await encryptKey(secret, PASSWORD, { kind: 'trustee', public: publicHex, ...SMALL });
  await failsWith(VoterKey.decrypt(encodeKeyFile(other), PASSWORD), 'the key file does not hold a voter key');
  const mislabelled = await encryptKey(secret, PASSWORD, { kind: KEY_KIND, public: key.publicHex, ...SMALL });
  await failsWith(
    VoterKey.decrypt(encodeKeyFile(mislabelled), PASSWORD),
    "the key file's public key does not match its secret key",
  );
  for (const raw of [new Uint8Array(32), new Uint8Array(32).fill(0xff), new Uint8Array(31).fill(1)]) {
    const invalid = await encryptKey(raw, PASSWORD, { kind: KEY_KIND, public: publicHex, ...SMALL });
    await failsWith(VoterKey.decrypt(encodeKeyFile(invalid), PASSWORD), 'the key file does not hold a valid voter key');
  }
});

test('keyfile: castBallot casts in the mode the election uses', async () => {
  for (const name of ['ranked4', 'pairwise3']) {
    const raw = VECTORS.deterministic.elections.fixtures.find((item) => item.name === name);
    const config = ElectionConfig.fromObj(raw.config);
    const electionKey = Point.fromHex(raw.election_key);
    const rings = assignRings(config.electionId, raw.roll.map((hex) => Point.fromHex(hex)), config.ringSize);
    const key = new VoterKey(scalarFromHex(raw.voter_secrets[1]));
    const ranking = config.candidates.map((_, i) => i).reverse();
    const ballot = await key.castBallot(config, electionKey, rings, ranking);
    assert.ok(ballot.keyImage.equals(key.keyImage(config.electionId)));
    if (name === 'ranked4') {
      assert.ok(ballot instanceof RankedBallot);
      assert.ok(verifyRankedBallot(config, electionKey, rings[ballot.ringIndex], ballot));
    } else {
      assert.ok(ballot instanceof PairwiseBallot);
      assert.ok(verifyPairwiseBallot(config, electionKey, rings[ballot.ringIndex], ballot));
    }
    await assert.rejects(key.castBallot(config, electionKey, rings, [0]), (error) => error instanceof ValidationError);
    await assert.rejects(key.castBallot({}, electionKey, rings, ranking), (error) => error instanceof ValidationError);
    const outsider = new VoterKey(scalarFromHex(raw.outsider_secret));
    await assert.rejects(outsider.castBallot(config, electionKey, rings, ranking), (error) => error instanceof ValidationError);
  }
});

// -- interop with Python ----------------------------------------------------------------------------

test('keyfile interop: a key file written here, for Python when MEDIVOTE_KEYFILE_OUT is set', async () => {
  // At the default cost when Python is going to read it; small otherwise, to keep this file fast.
  const out = process.env.MEDIVOTE_KEYFILE_OUT;
  const key = new VoterKey(scalarFromHex(VECTORS.deterministic.elections.fixtures[1].voter_secrets[3]));
  const data = await key.encrypt(PASSWORD, out ? {} : SMALL);
  assert.equal(decodeKeyFile(data).n, out ? DEFAULT_SCRYPT_N : 1024);
  assert.equal((await VoterKey.decrypt(data, PASSWORD)).publicHex, key.publicHex);
  const document = { file_hex: toHex(data), password: PASSWORD, public: key.publicHex, default_n: DEFAULT_SCRYPT_N };
  if (out) writeFileSync(out, JSON.stringify(document));
});

test('keyfile interop: a key file written by Python opens here when MEDIVOTE_KEYFILE_IN is set', async () => {
  const request = process.env.MEDIVOTE_KEYFILE_IN
    ? JSON.parse(readFileSync(process.env.MEDIVOTE_KEYFILE_IN, 'utf8'))
    : { file_hex: toHex(u(PYTHON_FILE)), password: PASSWORD, public: baseMul(PYTHON_SECRET).toHex() };
  const key = await VoterKey.decrypt(fromHex(request.file_hex), request.password);
  assert.equal(key.publicHex, request.public);
  await failsWith(VoterKey.decrypt(fromHex(request.file_hex), request.password + 'x'), DECRYPT_FAILED);
});
