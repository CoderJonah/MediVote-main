// A scripted voter: the voting page's own code against a real node.
//
// Not a test file itself.  tests/integration/test_web_against_node.py starts a
// Python node on 127.0.0.1, runs an election on it and calls
//
//     node web/tests/live_voter.mjs <job.json> <out.json>
//
// The job names the node (`url`, a loopback origin), the genesis file and a
// list of `steps`; what each step saw is written to the out file as JSON and
// the Python test compares it with the node's own state.
//
// What "the page" means here: `start(document, environment)` of web/app.mjs is
// what a browser runs.  It is run here unchanged, on the stand-in document of
// fake_dom.mjs built from the plain.html THE NODE SERVES, and every button is
// pressed through its listener.  The network is the real one (Node's fetch to
// the node); a recorder in between writes down every request, and for the
// steps that say so alters the node's answers the way a lying node would.
//
// The script exits non-zero when a step fails; a refusal the job expected is
// not a failure, a refusal it did not expect is.

import assert from 'node:assert/strict';
import { readFileSync, writeFileSync } from 'node:fs';

import { KEY_FILE_NAME, start } from '../app.mjs';
import { Genesis, MAX_PAGE, NodeClient, OPTIONAL_PARAM_KEYS, PARAM_KEYS, PATHS, STATE_KEYS } from '../js/medivote/api.mjs';
import { canonicalBytes, canonicalLoads, fromHex, toHex } from '../js/medivote/codec.mjs';
import { baseMul } from '../js/medivote/group.mjs';
import { Tx } from '../js/medivote/tx.mjs';
import { FakeDocument } from './fake_dom.mjs';

const [jobPath, outPath] = process.argv.slice(2);
const job = JSON.parse(readFileSync(jobPath, 'utf8'));
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
const realFetch = globalThis.fetch;

// -- everything a page could leak a secret through is a trap ------------------------------------
//
// The page's code runs with these in place.  Touching any of them is recorded,
// and the run fails at the end if anything was.

const touched = [];
const trap = (name) => new Proxy(function trapped() {}, {
  get: (_, key) => (typeof key === 'symbol' ? undefined : (touched.push(`${name}.${key}`), undefined)),
  set: (_, key) => (touched.push(`${name}.${String(key)} =`), true),
  apply: () => (touched.push(`${name}()`), undefined),
  construct: () => (touched.push(`new ${name}`), {}),
});
for (const name of ['localStorage', 'sessionStorage', 'indexedDB', 'caches', 'cookieStore', 'history', 'location', 'WebSocket', 'XMLHttpRequest', 'EventSource', 'BroadcastChannel']) {
  const watched = trap(name);
  Object.defineProperty(globalThis, name, { configurable: true, get: () => (touched.push(name), watched), set: () => touched.push(`${name} =`) });
}
// The page is handed its fetch (the recorder below).  Nothing may go around it.
globalThis.fetch = (...args) => {
  touched.push(`fetch(${String(args[0])}) outside the page's own fetch`);
  throw new Error('a request went around the page\'s fetch');
};
for (const method of ['log', 'info', 'warn', 'error', 'debug', 'trace', 'dir', 'table']) {
  console[method] = () => touched.push(`console.${method}`);
}

// -- the network: the real node, with every request written down ---------------------------------

const ATTACKER_KEY = baseMul(0x1234567n).toHex(); // a key whose secret the "node" knows

/** Decode the JSON of an answer, change it, encode it again. */
const edit = (text, change) => {
  const data = JSON.parse(text);
  return JSON.stringify(change(data) ?? data);
};

/** The value inside a state proof, changed and put back (the path is left as it was: the proof no longer holds). */
function forgeProof(data, change) {
  if (!data.proof) return data;
  const value = canonicalLoads(fromHex(data.proof.value));
  data.proof.value = toHex(canonicalBytes(change(value)));
  return data;
}

// What a lying node could answer.  Each takes the request path and the honest answer's text.
const TAMPER = {
  // Its own election key, in the view and in the "proof" of the state entry.
  'forged-key-proof': (path, text, electionId) => {
    if (path === PATHS.election(electionId)) return edit(text, (answer) => void (answer.data.election_key = ATTACKER_KEY));
    if (path === PATHS.state(STATE_KEYS.electionKey(electionId))) return edit(text, (data) => forgeProof(data, (value) => ({ ...value, election_key: ATTACKER_KEY })));
    return text;
  },
  // Its own election key, and no proofs at all ("the state has no such entry").
  'key-without-proof': (path, text, electionId) => {
    if (path === PATHS.election(electionId)) return edit(text, (answer) => void (answer.data.election_key = ATTACKER_KEY));
    if (path.startsWith('/v1/state?')) return edit(text, (data) => ({ ...data, proof: null, value: null }));
    return text;
  },
  // Honest answers, but no proof of anything.
  'no-proofs': (path, text) => (path.startsWith('/v1/state?') ? edit(text, (data) => ({ ...data, proof: null, value: null })) : text),
  // A ring with one member replaced by the node's own key, in the view and in the "proof".
  'forged-ring-proof': (path, text, electionId) => {
    if (path === PATHS.ring(electionId, 0)) return edit(text, (answer) => void (answer.data.members[0] = ATTACKER_KEY));
    if (path === PATHS.state(STATE_KEYS.ring(electionId, 0))) return edit(text, (data) => forgeProof(data, (value) => [ATTACKER_KEY, ...value.slice(1)]));
    return text;
  },
  // A node that does not say which chain it serves, so that only the checks on its answers can tell.
  'hide-identity': (path, text) => (path === PATHS.status() ? edit(text, (data) => { delete data.chain_id; delete data.genesis_hash; }) : text),
  // Commits with a signature changed: the header the page would trust is not signed.
  'unsigned-blocks': (path, text) => {
    if (!/^\/v1\/blocks\/\d+$/.test(path)) return text;
    return edit(text, (data) => {
      if (typeof data.commit !== 'string') return;
      const commit = canonicalLoads(fromHex(data.commit));
      const signature = commit.signatures[0].signature;
      commit.signatures[0].signature = (signature[0] === '0' ? '1' : '0') + signature.slice(1);
      data.commit = toHex(canonicalBytes(commit));
    });
  },
};

function recorder(tamperName = null, electionId = null) {
  const log = [];
  const tamper = tamperName === null ? null : TAMPER[tamperName];
  assert.ok(tamperName === null || tamper, `no such lie: ${tamperName}`);
  const fetch = async (input, init = {}) => {
    const target = String(input);
    assert.ok(target.startsWith(`${job.url}/plain.html`), `a request left the node's origin: ${target}`);
    const path = target.slice(job.url.length);
    log.push({ method: init.method ?? 'GET', path, body: init.body ?? null, headers: init.headers ?? {}, credentials: init.credentials ?? null });
    const response = await realFetch(target, init);
    if (tamper === null) return response;
    const text = await response.text();
    return { ok: response.ok, status: response.status, text: async () => (response.ok ? tamper(path, text, electionId) : text) };
  };
  return { log, fetch };
}

/** What a recorded request log may hold: GETs, and POSTs of one transaction to /v1/txs.  Returns the ballots posted. */
function auditRequests(log) {
  const posted = [];
  for (const request of log) {
    assert.ok(request.method === 'GET' || request.method === 'POST', request.method);
    assert.equal(request.credentials, 'omit', 'no cookies, no HTTP authentication');
    assert.deepEqual(Object.keys(request.headers).sort(), request.method === 'GET' ? ['accept'] : ['accept', 'content-type']);
    assert.ok(request.path.startsWith('/v1/'), request.path);
    if (request.method === 'GET') {
      assert.equal(request.body, null);
      continue;
    }
    assert.equal(request.path, '/v1/txs', 'the only thing ever posted is a transaction');
    const body = JSON.parse(request.body);
    assert.deepEqual(Object.keys(body), ['tx']);
    const tx = Tx.decode(fromHex(body.tx));
    assert.equal(tx.type, 'ballot_cast');
    assert.equal(tx.isSigned, false, 'a ballot carries no account signature: the ring signature is inside it');
    assert.deepEqual(Object.keys(tx.payload).sort(), ['ballot', 'election_id']);
    posted.push({ tx_id: toHex(tx.txId), election_id: tx.payload.election_id, ballot_keys: Object.keys(tx.payload.ballot).sort(), bytes: body.tx.length / 2 });
  }
  return posted;
}

// -- the page ----------------------------------------------------------------------------------------

let pageHtml = null;
let served = null;

/** plain.html as the node serves it, with the headers it came with. */
async function loadPage() {
  if (pageHtml !== null) return;
  const response = await realFetch(`${job.url}/plain.html`);
  const html = await response.text();
  served = {
    status: response.status,
    content_type: response.headers.get('content-type'),
    csp: response.headers.get('content-security-policy'),
    nosniff: response.headers.get('x-content-type-options'),
    cache: response.headers.get('cache-control'),
    html,
  };
  assert.equal(response.status, 200);
  pageHtml = html.replace(/<!--[\s\S]*?-->/g, '');
}

class Page {
  constructor(tamperName = null, electionId = null) {
    this.doc = new FakeDocument(pageHtml);
    Object.defineProperty(this.doc, 'cookie', { get: () => (touched.push('document.cookie'), ''), set: () => touched.push('document.cookie =') });
    this.net = recorder(tamperName, electionId);
    this.downloads = [];
    this.session = start(this.doc, {
      fetch: this.net.fetch,
      origin: job.url,
      readFile: async (file) => file.bytes,
      download: (name, bytes) => this.downloads.push({ name, bytes }),
    });
  }

  $(id) {
    const node = this.doc.getElementById(id);
    assert.ok(node, `the page has no #${id}`);
    return node;
  }

  text(id) {
    return this.$(id).textContent;
  }

  lines(id) {
    return this.$(id).children.map((child) => child.textContent);
  }

  /** Press a button; returns what the alert box says afterwards ('' when all went well). */
  async click(id, options = {}) {
    await this.$(id).fire('click', options);
    return this.text('error-box');
  }

  async connect(genesisBytes) {
    this.$('genesis-file').files = [{ bytes: genesisBytes }];
    assert.equal(this.$('node-address').value, job.url, 'the page offers its own origin as the node');
    return this.click('connect-button');
  }

  async loadElection(electionId) {
    this.$('election-id').value = electionId;
    return this.click('election-button');
  }

  async loadKey(path, password) {
    this.$('key-file').files = [{ bytes: new Uint8Array(readFileSync(path)) }];
    this.$('key-password').value = password;
    const error = await this.click('key-load-button');
    assert.equal(this.$('key-password').value, '', 'the password does not stay in its field');
    return error;
  }

  async rank(ranking) {
    for (const candidate of ranking) await this.$(`add-${candidate}`).fire('click');
  }

  posts() {
    return this.net.log.filter((request) => request.method === 'POST').length;
  }
}

const genesisBytes = (path = job.genesis) => new Uint8Array(readFileSync(path));

// -- the steps -----------------------------------------------------------------------------------------

const STEPS = {
  /** Decode a genesis file with the page's decoder (no node needed). */
  async genesis(step) {
    const out = { param_keys: Array.from(PARAM_KEYS), optional_param_keys: Array.from(OPTIONAL_PARAM_KEYS) };
    try {
      const genesis = Genesis.decode(genesisBytes(step.file));
      return { ...out, ok: true, chain_id: genesis.chainId, hash: toHex(genesis.hash), validators_hash: toHex(genesis.validatorsHash), validators: genesis.validators.length, quorum_power: genesis.quorumPower };
    } catch (error) {
      return { ...out, ok: false, error: `${error.constructor.name}: ${error.message}` };
    }
  },

  /** Step 3 of the page, "I need a new key": the key file is written to `key_out`, the registration line returned. */
  async register(step) {
    const page = new Page();
    assert.equal(await page.connect(genesisBytes()), '');
    assert.equal(await page.loadElection(step.election), '');
    page.$('new-password').value = step.password;
    page.$('new-password-again').value = step.password;
    assert.equal(await page.click('key-create-button'), '');
    assert.equal(page.$('new-password').value + page.$('new-password-again').value, '', 'the passwords do not stay in their fields');
    assert.equal(page.downloads.length, 1);
    assert.equal(page.downloads[0].name, KEY_FILE_NAME);
    writeFileSync(step.key_out, page.downloads[0].bytes, { mode: 0o600 });
    assert.equal(page.posts(), 0, 'making a key sends nothing');
    auditRequests(page.net.log);
    return { registration_line: page.$('registration-line').value, key_output: page.text('key-output'), requests: page.net.log };
  },

  /** The whole page, steps 1 to 6, for one voter: connect, load, open the key file, rank, review, cast, check. */
  async vote(step) {
    const page = new Page();
    assert.equal(await page.connect(genesisBytes()), '');
    const chain = page.text('chain-output');
    assert.equal(await page.loadElection(step.election), '');
    const electionChecks = page.lines('election-checks');
    assert.equal(await page.loadKey(step.key_file, step.password), '');
    const keyOutput = page.text('key-output');
    assert.match(keyOutput, /This key is on the voter roll/);
    await page.rank(step.ranking);
    const rankingStatus = page.text('ranking-status');
    assert.equal(page.$('cast-button').disabled, true);
    assert.equal(page.posts(), 0, 'nothing is sent before the voter casts');
    assert.equal(await page.click('review-button'), '');
    const review = page.text('review-output');
    assert.equal(page.$('cast-button').disabled, true, 'not before the box is ticked');
    page.$('confirm-final').checked = true;
    await page.$('confirm-final').fire('change');
    assert.equal(await page.click('cast-button'), '');
    assert.equal(page.posts(), 1, 'exactly one transaction was sent');
    const castStatus = page.text('cast-status');
    const receipt = { election_id: page.$('receipt-election').value, tx_id: page.$('receipt-tx').value, key_image: page.$('receipt-image').value };

    // The key is gone from the page once the ballot is out.
    assert.equal(page.session.hasKey, false);
    assert.equal(page.$('registration-line').value, '');
    assert.match(page.text('key-output'), /your key was removed from this page/);
    const afterCast = await page.click('review-button');
    assert.equal(afterCast, 'Load or create your key first.');
    assert.equal(await page.click('cast-button', { evenIfDisabled: true }), 'Tick the box above the button first.');
    assert.equal(page.posts(), 1);

    // Step 6: find it on the chain (a new ballot needs a block or two).
    let checkOutput = '';
    for (let i = 0; i < 400; i++) {
      assert.equal(await page.click('check-button'), '');
      checkOutput = page.text('check-output');
      if (/^Verified: /.test(checkOutput) || /^FAILED/.test(checkOutput)) break;
      await sleep(25);
    }
    const posted = auditRequests(page.net.log);
    assert.equal(posted.length, 1);
    assert.equal(posted[0].tx_id, receipt.tx_id);
    assert.equal(posted[0].election_id, step.election);
    return { receipt, chain, election_checks: electionChecks, key_output: keyOutput, ranking_status: rankingStatus, review, cast_status: castStatus, check_output: checkOutput, check_list: page.lines('check-list'), posted: posted[0], requests: page.net.log };
  },

  /**
   * A voter the page must turn away.  `stage` says where: `connect`,
   * `election`, or `review`; `expect` is a pattern the alert must match.
   * After the refusal every remaining button is pressed anyway, the cast
   * button even though it is disabled, and nothing may have been posted.
   */
  async refuse(step) {
    const page = new Page(step.lie ?? null, step.election);
    const said = [];
    const expect = new RegExp(step.expect);
    let refusedAt = null;
    const stage = async (name, action) => {
      const error = await action();
      said.push([name, error]);
      if (refusedAt === null && error !== '') {
        assert.equal(name, step.stage, `refused at "${name}" with: ${error}`);
        assert.match(error, expect);
        refusedAt = name;
      } else if (refusedAt === null) {
        assert.notEqual(name, step.stage, `"${name}" was expected to refuse and did not`);
      }
    };
    await stage('connect', () => page.connect(genesisBytes(step.genesis ?? job.genesis)));
    await stage('election', () => page.loadElection(step.election));
    const electionChecks = page.lines('election-checks');
    await stage('key', () => page.loadKey(step.key_file, step.password));
    if (page.doc.getElementById(`add-${step.ranking[0]}`)) await page.rank(step.ranking);
    await stage('review', () => page.click('review-button'));
    assert.equal(refusedAt, step.stage, `nothing refused: ${JSON.stringify(said)}`);
    // No ballot was built: nothing to tick, nothing to cast, and a forced press sends nothing either.
    assert.equal(page.$('confirm-final').disabled, true);
    assert.equal(page.$('cast-button').disabled, true);
    const forced = [await page.click('cast-button', { evenIfDisabled: true })];
    page.$('confirm-final').checked = true;
    forced.push(await page.click('cast-button', { evenIfDisabled: true }));
    assert.deepEqual(forced, ['Tick the box above the button first.', 'Review your ballot first.']);
    assert.equal(page.text('review-output'), '', 'no review of a ballot that was not built');
    assert.equal(page.posts(), 0, 'nothing was sent');
    auditRequests(page.net.log);
    return { refused_at: refusedAt, said, forced, election_checks: electionChecks, posts: page.posts(), requests: page.net.log };
  },

  /** A voter who has voted presses "cast" again with the same key: the node refuses, the page says so. */
  async vote_again(step) {
    const page = new Page();
    assert.equal(await page.connect(genesisBytes()), '');
    assert.equal(await page.loadElection(step.election), '');
    assert.equal(await page.loadKey(step.key_file, step.password), '');
    await page.rank(step.ranking);
    assert.equal(await page.click('review-button'), '');
    page.$('confirm-final').checked = true;
    await page.$('confirm-final').fire('change');
    const error = await page.click('cast-button');
    assert.notEqual(error, '', 'a second ballot with the same key is not accepted');
    assert.equal(page.$('receipt-tx').value, '', 'and gives no receipt');
    return { error, cast_status: page.text('cast-status'), posted: auditRequests(page.net.log), requests: page.net.log };
  },

  /** Step 7 of the page: the result, its table and the node's explanation. */
  async result(step) {
    const page = new Page(step.lie ?? null, step.election);
    assert.equal(await page.connect(genesisBytes()), '');
    page.$('election-id').value = step.election;
    assert.equal(await page.click('result-button'), '');
    const explanation = page.$('explanation-output');
    auditRequests(page.net.log);
    return {
      result_output: page.text('result-output'),
      result_lines: page.lines('result-output'),
      caption: page.text('result-caption'),
      head: page.$('result-head').children.map((row) => row.children.map((cell) => cell.textContent)),
      body: page.$('result-body').children.map((row) => row.children.map((cell) => cell.textContent)),
      agreement: page.text('agreement-output'),
      explanation_text: explanation.textContent,
      explanation_intro: explanation.children[0]?.textContent ?? null,
      explanation_headings: explanation.children.filter((child) => child.tagName === 'h4').map((child) => child.textContent),
      explanation_paragraphs: explanation.children.filter((child) => child.tagName === 'p').map((child) => child.textContent),
      requests: page.net.log,
    };
  },

  /** Every election route of the client (api.mjs), as the node answers it now. */
  async routes(step) {
    const { log, fetch } = recorder();
    const client = new NodeClient(job.url, { genesis: Genesis.decode(genesisBytes()), fetch });
    const id = step.election;
    const caught = async (promise) => promise.then(
      (value) => ({ ok: true, value }),
      (error) => ({ ok: false, error: error.constructor.name, status: error.status ?? null, code: error.code ?? null, message: error.message }),
    );
    const out = {};
    out.elections = await client.elections();
    out.raw_election = await client.view(PATHS.election(id));
    const election = await client.election(id);
    out.election = {
      status: election.status, ring_sizes: election.ringSizes, ballot_count: election.ballotCount, roll_count: election.rollCount, roll_sealed: election.rollSealed,
      election_key: election.electionKey === null ? null : election.electionKey.toHex(), view_height: election.viewHeight, chain_time_ms: election.chainTimeMs,
      has_result: election.result !== null, checks: election.checks, config: election.config.toObj(),
    };
    for (const kind of ['ceremony', 'roll']) out[kind] = await client.electionView(kind, id);
    for (const kind of ['ballots', 'decryption', 'positions']) {
      out[kind] = await client.electionView(kind, id, 0, MAX_PAGE); // the largest page the client allows is one the node serves
      out[`${kind}_default`] = await client.electionView(kind, id);
      out[`${kind}_page`] = await client.electionView(kind, id, 1, 2);
    }
    out.rings = [];
    for (let index = 0; index < election.ringSizes.length; index++) {
      const raw = await client.view(PATHS.ring(id, index));
      const { keys, checks } = await client.ring(id, index, election.ringSizes[index]);
      out.rings.push({ raw, keys: keys.map((key) => key.toHex()), checks });
    }
    out.all_rings = await caught(client.rings(id, election.ringSizes).then(({ rings, checks }) => ({ sizes: rings.map((ring) => ring.length), checks })));
    out.no_such_ring = await caught(client.ring(id, election.ringSizes.length + 5));
    out.result = await client.result(id);
    out.explanation = await client.explanation(id);
    out.key_images = [];
    for (const image of step.key_images ?? []) out.key_images.push(await client.keyImage(id, image));
    // An election the chain does not have: the node's 404, on every route.
    const unknown = 'cd'.repeat(32);
    out.unknown = {
      election: await caught(client.election(unknown)),
      ceremony: await caught(client.electionView('ceremony', unknown)),
      roll: await caught(client.electionView('roll', unknown)),
      ballots: await caught(client.electionView('ballots', unknown)),
      decryption: await caught(client.electionView('decryption', unknown)),
      positions: await caught(client.electionView('positions', unknown)),
      ring: await caught(client.ring(unknown, 0)),
      result: await caught(client.result(unknown)),
      explanation: await caught(client.explanation(unknown)),
    };
    out.paths = log.map((request) => `${request.method} ${request.path}`);
    auditRequests(log);
    return out;
  },
};

// -- run -------------------------------------------------------------------------------------------------

const results = [];
let failure = null;
try {
  if (job.url !== undefined) {
    assert.match(job.url, /^http:\/\/127\.0\.0\.1:\d+$/, 'only a loopback node is ever asked');
    await loadPage();
  }
  for (const step of job.steps) {
    assert.ok(Object.hasOwn(STEPS, step.kind), `no such step: ${step.kind}`);
    results.push({ kind: step.kind, name: step.name ?? null, ...(await STEPS[step.kind](step)) });
  }
  assert.deepEqual(touched, [], 'the page touched storage, the address bar, the console or the network behind its fetch');
} catch (error) {
  failure = `${error?.constructor?.name}: ${error?.message}\n${error?.stack ?? ''}`;
}
writeFileSync(outPath, JSON.stringify({ steps: results, touched, served, failure }, (key, value) => (value instanceof Uint8Array ? toHex(value) : value)));
if (failure !== null) {
  process.stderr.write(`${failure}\n`);
  process.exitCode = 1;
}
