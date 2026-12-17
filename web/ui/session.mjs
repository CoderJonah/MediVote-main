// The voting flow without any DOM: what the page does, as plain calls that
// run under Node with a fake `fetch`.
//
//     const session = new VotingSession({ fetch });
//     session.loadGenesis(bytes);                 // the chain to trust
//     await session.connect('https://node...');   // a node of that chain
//     await session.loadElection(idHex);          // definition, key, rings
//     session.createKey() / await session.loadKey(bytes, password);
//     const preview = await session.prepare(ranking);   // builds the ballot
//     const receipt = await session.cast();              // posts it
//     const report = await session.checkReceipt(receipt);
//
// The voter's secret key lives inside a `VoterKey` (a private field) held by
// the session and nowhere else: it is not written to storage, not sent, not
// logged, and it is gone when the page is closed or `forgetKey()` is called.

import { RankedBallot, verifyRankedBallot } from '../js/medivote/ballot.mjs';
import { ApiError, ChainError, Genesis, NodeClient, check, combine } from '../js/medivote/api.mjs';
import { canonicalBytes, toHex } from '../js/medivote/codec.mjs';
import { MODE_PAIRWISE, ValidationError } from '../js/medivote/election.mjs';
import { CryptoError, MediVoteError } from '../js/medivote/errors.mjs';
import { VoterKey } from '../js/medivote/keyfile.mjs';
import { PairwiseBallot, verifyPairwiseBallot } from '../js/medivote/pairwise.mjs';
import { ringOf } from '../js/medivote/roll.mjs';
import { BALLOT_TX_TYPE, ballotTx } from '../js/medivote/tx.mjs';

export const MIN_PASSWORD_CHARS = 10;
export const RECEIPT_FORMAT = 'medivote-receipt';

/** Something the voter did is not possible (yet); the message is for the voter. */
export class FlowError extends MediVoteError {}

/** A message for the voter from any error; never a stack, never anything secret. */
export function explain(error) {
  if (error instanceof FlowError || error instanceof ApiError) return error.message;
  if (error instanceof ChainError) return `The node's answer is malformed: ${error.message}`;
  if (error instanceof ValidationError) return `Not allowed by the election's rules: ${error.message}`;
  if (error instanceof CryptoError) return error.message;
  return 'Something went wrong in this page. Nothing was sent.';
}

/**
 * Whether `error` is the node's own refusal of what was sent: it answered,
 * with a status that blames the request (4xx) and an error code.  Anything
 * else (no answer, an answer that cannot be read, a fault of the node) leaves
 * open what the node did with it.  The node's word either way.
 */
export function refusedByNode(error) {
  return error instanceof ApiError && Number.isInteger(error.status) && error.status >= 400 && error.status < 500 && typeof error.code === 'string';
}

const HEX64 = /^[0-9a-f]{64}$/;
const HEX66 = /^0[23][0-9a-f]{64}$/;

/**
 * Why this page cannot work in this browser, as a sentence for the voter, or
 * `''` when it can.  `platform` is the global object (the tests hand in others).
 *
 * Two things are needed and nothing stands in for either:
 * `crypto.getRandomValues` (every key, every ballot and every proof draws
 * from it) and `crypto.subtle` (the key file, the sealing of the ballot and
 * the validators' signatures).  A browser gives `crypto.subtle` only to a
 * page it calls secure: one loaded over https, or from this computer itself
 * (localhost).  Over plain http from another machine it is simply missing,
 * and without this check the page would fail later with words that are not
 * the reason (a correct password would be called wrong).
 */
export function platformProblem(platform = globalThis) {
  let source;
  try {
    source = platform?.crypto;
  } catch (error) {
    source = undefined;
  }
  const isObject = (value) => value !== null && (typeof value === 'object' || typeof value === 'function');
  if (!isObject(source) || typeof source.getRandomValues !== 'function') {
    return 'This page does nothing in this browser: it has no secure random number generator (crypto.getRandomValues), and without one no key and no ballot can be made safely. Use a current browser.';
  }
  const subtle = source.subtle;
  if (!isObject(subtle) || ['digest', 'importKey', 'deriveKey', 'encrypt', 'decrypt', 'verify'].some((name) => typeof subtle[name] !== 'function')) {
    const insecure = platform?.isSecureContext === false ? ' That is the case here: this page was not loaded over a secure address.' : '';
    return (
      'This page does nothing here: the browser does not give it its cryptography (crypto.subtle), which it needs to open or save a key file, to seal a ballot and to check the signatures of the validators. ' +
      `Browsers give it only to pages loaded over https, or from this computer itself (localhost).${insecure} Open this page over https, in a current browser.`
    );
  }
  return '';
}

/** Milliseconds since 1970 as a UTC date and time, without relying on the browser's locale. */
export function formatTime(ms) {
  if (!Number.isSafeInteger(ms) || ms < 0 || ms > 8.64e15) return 'unknown time';
  return new Date(ms).toISOString().replace('T', ' ').replace(/\.\d{3}Z$/, ' UTC');
}

/** A receipt as the text of a small file, and back.  Nothing in it is secret, but see the page's notes. */
export function encodeReceipt(receipt) {
  return new TextDecoder().decode(
    canonicalBytes({
      election_id: receipt.electionId,
      format: RECEIPT_FORMAT,
      key_image: receipt.keyImage,
      tx_id: receipt.txId,
      version: 1,
    }),
  );
}

export function decodeReceipt(text) {
  let obj;
  try {
    obj = JSON.parse(text);
  } catch (error) {
    obj = null;
  }
  if (
    obj === null || typeof obj !== 'object' || obj.format !== RECEIPT_FORMAT || obj.version !== 1 ||
    !HEX64.test(String(obj.election_id)) || !HEX64.test(String(obj.tx_id)) || !HEX66.test(String(obj.key_image))
  ) {
    throw new FlowError('This is not a receipt file.');
  }
  return { electionId: obj.election_id, txId: obj.tx_id, keyImage: obj.key_image };
}

export class VotingSession {
  #fetch;
  #platform;
  #voter = null;
  #prepared = null;
  // What an unfinished `prepare` or `loadElection` was started for.  Both wait
  // (for the node, for the ballot's proofs) and the voter can do other things
  // meanwhile: remove the key, change the ranking, load another election.
  // Each such change moves a counter, and whoever waited then drops its work
  // instead of putting it where the change had just cleared it.
  #ballotEpoch = 0;
  #electionEpoch = 0;

  constructor(options = {}) {
    this.#fetch = options?.fetch ?? globalThis.fetch;
    this.#platform = options?.platform ?? globalThis;
    this.genesis = null;
    this.client = null;
    this.election = null;
    this.rings = null;
    this.ringChecks = [];
    this.receipt = null;
  }

  // -- step 1: the chain and a node ------------------------------------------------------

  /** Load the genesis file's bytes.  Returns what to show; the hash is what the voter compares. */
  loadGenesis(data) {
    let genesis;
    try {
      genesis = Genesis.decode(data);
    } catch (error) {
      if (error instanceof ChainError) throw new FlowError(`This is not a genesis file: ${error.message}`);
      throw error;
    }
    this.genesis = genesis;
    this.client = null;
    this.#resetElection();
    return { chainId: genesis.chainId, hashHex: toHex(genesis.hash), validators: genesis.validators.length, totalPower: genesis.totalPower, quorumPower: genesis.quorumPower };
  }

  /** Point the session at a node and ask for its status (which is shown as the node's own claim). */
  async connect(address) {
    if (this.genesis === null) throw new FlowError('Load the genesis file first.');
    const client = new NodeClient(address, { genesis: this.genesis, fetch: this.#fetch });
    const status = await client.status();
    const claimedChain = typeof status.chain_id === 'string' ? status.chain_id.slice(0, 32) : null;
    if (claimedChain !== null && claimedChain !== this.genesis.chainId) {
      throw new FlowError(`This node says it serves chain "${claimedChain}", not the chain of your genesis file.`);
    }
    // A chain of the same name with another genesis file (other validators): the
    // node says so itself in `genesis_hash`.  This catches a mistake early and
    // in plain words; a node that lies here is caught by the block checks.
    const claimedGenesis = typeof status.genesis_hash === 'string' ? status.genesis_hash : null;
    if (claimedGenesis !== null && claimedGenesis !== toHex(this.genesis.hash)) {
      throw new FlowError('This node says its chain started from another genesis file than yours (the hashes differ). Check the address and the file.');
    }
    this.client = client;
    this.#resetElection();
    return { origin: client.origin, height: Number.isSafeInteger(status.height) ? status.height : null, chainId: claimedChain };
  }

  #resetElection() {
    this.election = null;
    this.rings = null;
    this.ringChecks = [];
    this.#electionEpoch += 1;
    this.discardBallot();
  }

  /** Throw (a sentence for the voter) unless this browser has what the page needs: `platformProblem`. */
  #requirePlatform() {
    const problem = platformProblem(this.#platform);
    if (problem !== '') throw new FlowError(problem);
  }

  /**
   * Throw away the ballot the last `prepare` built, and the one a `prepare`
   * that has not finished is still building.  The page calls this whenever
   * what the voter reviewed is no longer what is on the screen.
   */
  discardBallot() {
    this.#prepared = null;
    this.#ballotEpoch += 1;
  }

  // -- step 2: the election ------------------------------------------------------------------

  /** Load the election with this id (64 hex characters), its key and its rings, with all checks. */
  async loadElection(idHex) {
    if (this.client === null) throw new FlowError('Connect to a node first.');
    const id = typeof idHex === 'string' ? idHex.trim().toLowerCase() : '';
    if (!HEX64.test(id)) throw new FlowError('An election id is 64 characters, each 0 to 9 or a to f.');
    this.#resetElection();
    const client = this.client;
    const epoch = this.#electionEpoch;
    const stale = () => epoch !== this.#electionEpoch || client !== this.client;
    const changed = 'The node or the election was changed while this election was loading. Load the election again.';
    const election = await client.election(id);
    if (stale()) throw new FlowError(changed);
    if (election.checks.some((item) => item.ok === false)) {
      // A definition with another id, or a key that contradicts the chain: do not go on with it.
      const failed = election.checks.find((item) => item.ok === false);
      throw new FlowError(`Do not use this node for this election. Check failed: ${failed.what} (${failed.detail}).`);
    }
    let rings = null;
    let ringChecks = [];
    if (election.electionKey !== null && election.ringSizes.length > 0) {
      const loaded = await client.rings(id, election.ringSizes);
      if (stale()) throw new FlowError(changed);
      if (loaded.checks.some((item) => item.ok === false)) {
        throw new FlowError(`Do not use this node for this election. Check failed: ${loaded.checks[0].what} (${loaded.checks[0].detail}).`);
      }
      rings = loaded.rings;
      ringChecks = loaded.checks;
    }
    this.election = election;
    this.rings = rings;
    this.ringChecks = ringChecks;
    return this.electionSummary();
  }

  electionSummary() {
    const election = this.#requireElection();
    const { config } = election;
    return {
      idHex: election.idHex,
      title: config.title,
      candidates: Array.from(config.candidates),
      mode: config.ballotMode,
      rule: config.tallyRule,
      allowTruncation: config.allowTruncation,
      opens: formatTime(config.opensAtMs),
      closes: formatTime(config.closesAtMs),
      status: election.status,
      ballotCount: election.ballotCount,
      canVote: election.electionKey !== null && this.rings !== null,
      voters: election.ringSizes.reduce((sum, size) => sum + size, 0),
      result: election.result,
      checks: [...election.checks, ...this.ringChecks, check('the status and the number of ballots', null, 'these are the node\'s own words')],
    };
  }

  #requireElection() {
    if (this.election === null) throw new FlowError('Load an election first.');
    return this.election;
  }

  // -- step 3: the voter's key -----------------------------------------------------------------

  get hasKey() {
    return this.#voter !== null;
  }

  /** Make a new key in this page.  Returns its public key (hex). */
  createKey() {
    this.#requirePlatform();
    this.#voter = VoterKey.generate();
    this.discardBallot();
    return { publicHex: this.#voter.publicHex };
  }

  /** The bytes of the key file for the key in this session, encrypted under `password`. */
  async exportKey(password, repeated, options = {}) {
    this.#requirePlatform();
    const voter = this.#requireKey();
    if (typeof password !== 'string' || Array.from(password).length < MIN_PASSWORD_CHARS) {
      throw new FlowError(`Choose a password of at least ${MIN_PASSWORD_CHARS} characters. Whoever has the file and guesses the password can vote for you.`);
    }
    if (password !== repeated) throw new FlowError('The two passwords are not the same.');
    return voter.encrypt(password, options);
  }

  /** Load a key file.  A wrong password and a damaged file give the same message. */
  async loadKey(data, password, options = {}) {
    this.#requirePlatform();
    let voter;
    try {
      voter = await VoterKey.decrypt(data, password, options);
    } catch (error) {
      if (error instanceof CryptoError) throw new FlowError(`The key file could not be opened: ${error.message}.`);
      throw error;
    }
    this.#voter = voter;
    this.discardBallot();
    return { publicHex: voter.publicHex };
  }

  /** Drop the key from this session. */
  forgetKey() {
    this.#voter = null;
    this.discardBallot();
  }

  #requireKey() {
    if (this.#voter === null) throw new FlowError('Load or create your key first.');
    return this.#voter;
  }

  /** The line to send to the registrar: public key and proof of possession for this election. */
  registrationLine() {
    return this.#requireKey().registrationLine(this.#requireElection().config.electionId);
  }

  /** Whether the key in this session is on the election's roll, and in which ring. */
  eligibility() {
    const voter = this.#requireKey();
    const election = this.#requireElection();
    if (this.rings === null) {
      // No rings were loaded (and proved).  Whether the roll is sealed is the node's word here.
      const reason = election.rollSealed
        ? 'The node says the voter roll of this election is sealed, but the groups of voters (rings) are not made yet or the election key is not ready. Until they are, this page cannot tell whether this key is on the roll.'
        : 'The voter roll of this election is not sealed yet.';
      return { onRoll: false, reason };
    }
    try {
      const ringIndex = ringOf(this.rings, voter.publicKey);
      return { onRoll: true, ringIndex, ringSize: this.rings[ringIndex].length };
    } catch (error) {
      if (error instanceof ValidationError) return { onRoll: false, reason: 'This key is not on the voter roll of this election.' };
      throw error;
    }
  }

  // -- steps 4 and 5: build, review, cast -----------------------------------------------------

  /**
   * May a ballot be cast in the loaded election now, as far as this page can
   * tell?  `{open: true}` or `{open: false, reason}` (a sentence for the voter).
   *
   * Two things must agree: the node says the election is `open`, and the
   * chain's own clock (the time of the verified block the election key was
   * proved under) is inside the voting period of the verified definition.
   * The chain refuses a ballot outside the voting period anyway, but a
   * ballot that was SENT is out of the voter's hands: a node that gets one
   * before the opening holds a valid ballot it can cast later, whatever the
   * voter has decided by then.  So none is built, and none is sent.
   */
  votingPhase() {
    const election = this.#requireElection();
    const { config } = election;
    const opens = formatTime(config.opensAtMs);
    const notYet = `Voting in this election has not opened yet (it opens ${opens}). Load the election again once it is open.`;
    const over = 'Voting in this election is over.';
    if (election.status !== 'open') {
      const reason =
        election.status === 'setup' || election.status === 'ready'
          ? notYet
          : election.status === 'closed' || election.status === 'tallied'
            ? over
            : election.status === 'failed'
              ? 'This election was abandoned. No ballot can be cast in it.'
              : `The node does not say that this election is open for voting (it reports the status: ${election.status ?? 'unknown'}).`;
      return { open: false, reason };
    }
    if (election.chainTimeMs !== null && election.chainTimeMs !== undefined) {
      if (election.chainTimeMs < config.opensAtMs) return { open: false, reason: `The node says this election is open, but the last block this page verified is from before the opening. ${notYet}` };
      if (election.chainTimeMs >= config.closesAtMs) return { open: false, reason: `The node says this election is open, but the last block this page verified is from after the close. ${over}` };
    }
    return { open: true, reason: '' };
  }

  /**
   * Build the ballot for `ranking` (candidate indices, most preferred first)
   * and return what the review shows.  Nothing is sent.  The ballot is
   * verified here before it is offered for casting.
   *
   * No ballot is built unless the election key and the rings were proved to
   * be the chain's.  A ballot is sealed to the election key and hides among
   * the keys of its ring, and both come from the node: a node that proves
   * nothing could hand out a key of its own and read the ranking, or a ring
   * it made up and learn which voter is casting.  `options.acceptUnverified`
   * (true) builds the ballot all the same and lists what was taken on trust
   * in `unverified`; the page does not offer this.
   *
   * No ballot is built outside the voting period either (`votingPhase`);
   * no option changes that.
   */
  async prepare(ranking, options = {}) {
    this.#requirePlatform();
    const voter = this.#requireKey();
    const election = this.#requireElection();
    const { config } = election;
    if (election.electionKey === null || this.rings === null) throw new FlowError('This election is not ready for voting.');
    const eligible = this.eligibility();
    if (!eligible.onRoll) throw new FlowError(eligible.reason);
    this.discardBallot();
    const epoch = this.#ballotEpoch;
    const unverified = [...election.checks, ...this.ringChecks].filter((item) => item.ok !== true);
    if (unverified.length > 0 && options?.acceptUnverified !== true) {
      throw new FlowError(
        `Your ballot was not built, and nothing was sent. This page could not verify: ${unverified.map((item) => item.what).join('; ')}. ` +
          'A node that does not prove these could give you an election key of its own and read your ranking, or a list of voters of its own and learn who you are. ' +
          'Use a node that proves its answers, in a browser that can check the signatures of the validators.',
      );
    }
    const phase = this.votingPhase();
    if (!phase.open) throw new FlowError(`Your ballot was not built, and nothing was sent. ${phase.reason}`);
    const rings = this.rings;
    const ballot = await voter.castBallot(config, election.electionKey, rings, ranking);
    // Building took a while.  If the key was removed or replaced meanwhile, another
    // election or node was loaded, or the page discarded the review, this ballot
    // is nobody's any more: it is dropped here and can never be cast.
    if (epoch !== this.#ballotEpoch || voter !== this.#voter || election !== this.election || rings !== this.rings) {
      throw new FlowError('Something was changed while your ballot was being built (the key, the election or your ranking). That ballot was thrown away and nothing was sent. Review your ballot again.');
    }
    const ring = rings[ballot.ringIndex];
    const valid =
      config.ballotMode === MODE_PAIRWISE
        ? ballot instanceof PairwiseBallot && verifyPairwiseBallot(config, election.electionKey, ring, ballot)
        : ballot instanceof RankedBallot && verifyRankedBallot(config, election.electionKey, ring, ballot);
    if (!valid) throw new FlowError('The ballot built here does not verify. Nothing was sent.');
    const tx = ballotTx(config.chainId, ballot.toObj());
    const preview = {
      electionId: election.idHex,
      title: config.title,
      ranking: Array.from(ranking),
      rankingNames: ranking.map((candidate) => config.candidates[candidate]),
      unrankedNames: config.candidates.filter((_, candidate) => !ranking.includes(candidate)),
      blank: ranking.length === 0,
      mode: config.ballotMode,
      txType: BALLOT_TX_TYPE,
      txBytes: tx.encode().length,
      txId: toHex(tx.txId),
      keyImage: ballot.keyImage.toHex(),
      ringIndex: ballot.ringIndex,
      ringSize: ring.length,
      chainId: config.chainId,
      node: this.client.origin,
      unverified,
    };
    this.#prepared = { tx, preview };
    return preview;
  }

  /**
   * The receipt the ballot built by the last `prepare` will have, or `null`
   * when there is none.  The page takes it before it sends: an answer of the
   * node can get lost on the way, and then this is all the voter has to find
   * out whether the ballot arrived.
   */
  pendingReceipt() {
    if (this.#prepared === null) return null;
    const { preview } = this.#prepared;
    return { electionId: preview.electionId, txId: preview.txId, keyImage: preview.keyImage };
  }

  /** Post the ballot built by the last `prepare`.  Returns the receipt. */
  async cast() {
    if (this.#prepared === null) throw new FlowError('Review your ballot first.');
    const prepared = this.#prepared;
    const { tx, preview } = prepared;
    const { txId } = await this.client.submitTx(tx);
    if (this.#prepared === prepared) this.#prepared = null;
    this.receipt = { electionId: preview.electionId, txId, keyImage: preview.keyImage };
    return this.receipt;
  }

  // -- step 7: the explanation of the count -------------------------------------------------------

  /**
   * Ask the node for the explanation of the loaded election's count:
   * `{found: false}` when it has none (no result yet, or a node without this
   * route), else `{found: true, explanation, height, checks}`.  The node's
   * own words: show it only after `explainedResult` (ui/result.mjs) found its
   * numbers to be the ones of the result.
   */
  async loadExplanation() {
    if (this.client === null) throw new FlowError('Connect to a node first.');
    return this.client.explanation(this.#requireElection().idHex);
  }

  // -- step 6: check the receipt ----------------------------------------------------------------

  /**
   * Look for the receipt's ballot on the chain.  Returns
   * `{found, height, time, checks, summary}`; `summary` is one of
   * "verified", "not verified", "FAILED" or "not found".
   */
  async checkReceipt(receipt) {
    if (this.client === null) throw new FlowError('Connect to a node first.');
    if (!receipt || !HEX64.test(String(receipt.txId)) || !HEX66.test(String(receipt.keyImage)) || !HEX64.test(String(receipt.electionId))) {
      throw new FlowError('A receipt has an election id, a transaction id and a key image.');
    }
    const located = await this.client.tx(receipt.txId);
    if (!located.found) {
      return { found: false, height: null, time: null, checks: [], summary: 'not found' };
    }
    const payload = located.tx.payload;
    const isBallot =
      located.tx.type === BALLOT_TX_TYPE &&
      payload?.election_id === receipt.electionId &&
      payload?.ballot?.signature?.key_image === receipt.keyImage;
    const checks = [
      check('the transaction carries the ballot with your key image, for this election', isBallot, isBallot ? '' : 'it is another transaction'),
      ...located.checks,
    ];
    const image = await this.client.keyImage(receipt.electionId, receipt.keyImage);
    if (image.recorded === true) {
      checks.push(...image.checks);
    } else {
      checks.push(check('your key image is recorded in the election state (the ballot was accepted, not only included)', null, image.checks[0]?.detail ?? 'no proof'));
    }
    const all = combine(checks);
    return {
      found: true,
      height: located.height,
      time: formatTime(located.timeMs),
      checks,
      summary: all === true ? 'verified' : all === false ? 'FAILED' : 'not verified',
    };
  }
}
