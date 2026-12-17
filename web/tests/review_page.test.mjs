// Independent review of the voting page (round 6): tests that try to break it.
//
// What is here, each with the check it would fail without:
//   1. every state an election can be in against every action the page offers;
//   2. text from the node and the chain is only ever text (a hostile title,
//      candidate names, status, error texts, explanation sentences);
//   3. the voter's key and password: never sent, never shown, never in an error;
//   4. work that was overtaken (key removed, ranking changed, election or node
//      changed while a ballot was being built or an election was loading);
//   5. a lost answer to the cast: the voter is left with a receipt and a way on;
//   6. a browser without random numbers or without crypto.subtle: nothing
//      works and the page says why;
//   7. randomness comes from crypto.getRandomValues and from nowhere else;
//   8. a node that lies about the ring.
//
// Everything runs under Node with the stand-in document (fake_dom.mjs): no
// browser exists on the machine this was written on.  docs/BROWSER_CHECKLIST.md
// lists what a person has to look at in a real one.

import assert from 'node:assert/strict';
import { readFileSync, readdirSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';

import { ChainError, Genesis, NodeClient, STATE_KEYS } from '../js/medivote/api.mjs';
import { scalarFromHex, scalarToHex } from '../js/medivote/group.mjs';
import { VoterKey } from '../js/medivote/keyfile.mjs';
import { start } from '../app.mjs';
import { FlowError, VotingSession, explain, platformProblem } from '../ui/session.mjs';
import { FakeDocument, FakeElement } from './fake_dom.mjs';
import { FakeNode, reply } from './fake_node.mjs';

const here = dirname(fileURLToPath(import.meta.url));
const web = join(here, '..');
const HTML = readFileSync(join(web, 'index.html'), 'utf8').replace(/<!--[\s\S]*?-->/g, '');
const PASSWORD = 'a long test password'; // protects test keys only
const SMALL = { scryptN: 1024 };
const ORIGIN = 'https://node.example';

const posts = (node) => node.requests.filter((request) => request.method === 'POST').length;
const secretOf = (node, voter) => scalarFromHex(node.raw.voter_secrets[voter]);
const keyFileOf = (node, voter) => new VoterKey(secretOf(node, voter)).encrypt(PASSWORD, SMALL);

/** The page on a stand-in document, talking to `node`. */
function openPage(node, more = {}) {
  const doc = new FakeDocument(HTML);
  const downloads = [];
  const session = start(doc, { fetch: node.fetch, origin: ORIGIN, readFile: async (file) => file.bytes, download: (name, bytes) => downloads.push({ name, bytes }), ...more });
  const $ = (id) => doc.getElementById(id);
  return { doc, $, session, downloads };
}

/** Steps 1 to 3 of the page: genesis and node, the election, the key file of `voter`. */
async function upToTheKey(node, page, voter = 0) {
  const { $ } = page;
  $('genesis-file').files = [{ bytes: node.genesisBytes }];
  await $('connect-button').fire('click');
  assert.equal($('error-box').textContent, '');
  $('election-id').value = node.id;
  await $('election-button').fire('click');
  assert.equal($('error-box').textContent, '');
  if (voter !== null) {
    $('key-file').files = [{ bytes: await keyFileOf(node, voter) }];
    $('key-password').value = PASSWORD;
    await $('key-load-button').fire('click');
    assert.equal($('error-box').textContent, '');
  }
}

/** Rank every candidate in ballot order by pressing the page's own buttons. */
async function rankAll(node, { $ }) {
  for (let candidate = 0; candidate < node.raw.config.candidates.length; candidate++) await $(`add-${candidate}`).fire('click');
}

async function sessionFor(node, voter) {
  const session = new VotingSession({ fetch: node.fetch });
  session.loadGenesis(node.genesisBytes);
  await session.connect(ORIGIN);
  if (voter !== undefined) await session.loadKey(await keyFileOf(node, voter), PASSWORD);
  return session;
}

/** A result (docs/TRANSACTIONS.md, "The result") in which candidate `winner` beats everybody once. */
function resultFor(n, winner) {
  const pairwise = Array.from({ length: n }, (_, i) => Array.from({ length: n }, (_, j) => (i === winner && j !== winner ? 1 : 0)));
  const ranking = [winner, ...Array.from({ length: n }, (_, i) => i).filter((i) => i !== winner)];
  return { ballots: 1, condorcet_winner: winner, details: {}, irv_winner: winner, n_candidates: n, pairwise, ranking, rule: 'irv', tie_broken: false, winner, winners_agree: true };
}

// -- 1. every state of an election against every action of the page ----------------------------------

// The fixture election opens at 1000 and closes at 2000 (chain time, milliseconds).  `view` is what the
// node says (medivote/election/queries.py `summary`), `blockTimeMs` the time of the blocks the validators
// signed.  `refusal` is what "Review my ballot" must answer; `null` marks the one state a ballot is built in.
const NOT_READY = /^This election is not ready for voting\.$/;
const STATES = [
  { name: 'key ceremony running: no election key', view: { status: 'setup', election_key: null, ring_sizes: [], roll_sealed: false, roll_count: 0 }, blockTimeMs: 500, refusal: NOT_READY, key: /not sealed yet/ },
  { name: 'election key made, roll still open', view: { status: 'setup', ring_sizes: [], roll_sealed: false }, blockTimeMs: 500, refusal: NOT_READY, key: /not sealed yet/ },
  { name: 'roll sealed, ring seed not made: no rings', view: { status: 'setup', ring_sizes: [], roll_sealed: true }, blockTimeMs: 500, refusal: NOT_READY, key: /is sealed, but the groups of voters/ },
  { name: 'ready: rings made, not open yet', view: { status: 'ready' }, blockTimeMs: 500, refusal: /^Your ballot was not built, and nothing was sent\. Voting in this election has not opened yet/, key: /is on the voter roll/ },
  { name: 'open', view: {}, blockTimeMs: 1500, refusal: null, key: /is on the voter roll/ },
  { name: 'closed, shares not all in', view: { status: 'closed', closed_height: 3 }, blockTimeMs: 2500, refusal: /^Your ballot was not built, and nothing was sent\. Voting in this election is over\./, key: /is on the voter roll/ },
  { name: 'closed, decrypting', view: { status: 'closed', closed_height: 3, decryption: { combined: 2, positions: 5 } }, blockTimeMs: 2500, refusal: /Voting in this election is over\./, key: /is on the voter roll/ },
  { name: 'tallied: the result is on the chain', view: { status: 'tallied' }, blockTimeMs: 2500, refusal: /Voting in this election is over\./, key: /is on the voter roll/, tallied: true },
  { name: 'failed during the ceremony', view: { status: 'failed', election_key: null, ring_sizes: [], failure: { height: 2, reason: 'ceremony deadline' } }, blockTimeMs: 500, refusal: NOT_READY, key: /not sealed yet|is sealed, but/ },
  { name: 'failed after the rings were made', view: { status: 'failed', failure: { height: 2, reason: 'decryption deadline' } }, blockTimeMs: 2500, refusal: /This election was abandoned\. No ballot can be cast in it\./, key: /is on the voter roll/ },
];

async function nodeIn(state, lie = {}) {
  const node = await FakeNode.create('ranked4');
  node.view = { ...state.view, ...lie };
  node.blockTimeMs = state.blockTimeMs;
  if (state.tallied) {
    node.result = resultFor(4, 2);
    node.state.set(STATE_KEYS.result(node.id), node.result);
  }
  await node.addBlock([]); // the newest block, the one proofs are under, carries this state's time
  return node;
}

test('review: every state of an election against every action of the page', async () => {
  for (const state of STATES) {
    const node = await nodeIn(state);
    const page = openPage(node);
    const { $, session } = page;
    const said = () => `${state.name}: ${$('error-box').textContent}`;

    // Loading the election and opening a key work in every state, and say where the election stands.
    await upToTheKey(node, page);
    assert.ok($('election-output').textContent.includes(`Status the node reports ${state.view.status ?? 'open'}`), state.name);
    assert.match($('key-output').textContent, state.key, state.name);
    assert.equal(JSON.parse($('registration-line').value).public, new VoterKey(secretOf(node, 0)).publicHex, 'the registration line is public and offered in every state');

    // Ranking is the voter's own business in every state; nothing is sent by it.
    await rankAll(node, page);
    assert.equal(posts(node), 0);

    await $('review-button').fire('click');
    if (state.refusal === null) {
      assert.equal($('error-box').textContent, '', said());
      assert.equal($('confirm-final').disabled, false);
      assert.equal($('cast-button').disabled, true, 'not before the box is ticked');
      assert.equal(posts(node), 0, 'reviewing sends nothing');
      $('confirm-final').checked = true;
      await $('confirm-final').fire('change');
      await $('cast-button').fire('click');
      assert.equal($('error-box').textContent, '', said());
      assert.equal(posts(node), 1);
      assert.equal(session.hasKey, false, 'the key leaves the page once the ballot is sent');
      await $('check-button').fire('click');
      assert.match($('check-output').textContent, /^Verified: your ballot is in block/);
    } else {
      // No ballot is built: nothing to confirm, nothing to press, nothing sent, nothing waiting in the session.
      assert.match($('error-box').textContent, state.refusal, said());
      assert.equal($('review-output').textContent, '');
      assert.equal($('confirm-final').disabled, true, state.name);
      assert.equal($('cast-button').disabled, true, state.name);
      assert.equal(session.pendingReceipt(), null, state.name);
      // ... also for a press that gets past the disabled button, a ticked box, and a direct call.
      await $('cast-button').fire('click', { evenIfDisabled: true });
      assert.equal($('error-box').textContent, 'Tick the box above the button first.');
      $('confirm-final').checked = true;
      await $('confirm-final').fire('change', { evenIfDisabled: true });
      assert.equal($('cast-button').disabled, true, `${state.name}: a tick alone enables nothing`);
      await $('cast-button').fire('click', { evenIfDisabled: true });
      assert.equal($('error-box').textContent, 'Review your ballot first.');
      await assert.rejects(session.cast(), FlowError);
      await assert.rejects(session.prepare([0, 1, 2, 3], { acceptUnverified: true }), FlowError, 'no option builds a ballot in this state');
      assert.equal(posts(node), 0, state.name);
      assert.equal(session.hasKey, true);
    }

    // Checking a receipt needs no particular state: an unknown one is "not known (yet)", never "verified".
    $('receipt-election').value = node.id;
    $('receipt-tx').value = 'ab'.repeat(32);
    $('receipt-image').value = '02' + 'cd'.repeat(32);
    await $('check-button').fire('click');
    assert.match($('check-output').textContent, /^The node does not know this transaction \(yet\)/, state.name);
    assert.equal($('check-list').children.length, 0);

    // The result: shown when it is on the chain (and proved), and in every other state said to be missing.
    await $('result-button').fire('click');
    assert.equal($('error-box').textContent, '', said());
    if (state.tallied) {
      assert.ok($('result-output').textContent.includes(`Winner: ${node.raw.config.candidates[2]}.`));
      assert.ok($('result-output').textContent.includes('Verified: the result is the one recorded on the chain'));
      assert.equal($('result-body').children.length, 4);
    } else {
      assert.equal($('result-output').textContent, `There is no result yet. The node reports the status: ${state.view.status ?? 'open'}.`, state.name);
      assert.equal($('result-body').children.length, 0);
      assert.equal($('explanation-output').textContent, '');
    }
    assert.equal(posts(node), state.refusal === null ? 1 : 0, `${state.name}: looking at the result sends nothing`);
  }
});

test('review: a node that calls a state "open" gets no ballot unless the signed blocks agree', async () => {
  // The same states with a node that lies about the status.  What stops the ballot is named for each.
  const expected = {
    'key ceremony running: no election key': NOT_READY,
    'election key made, roll still open': NOT_READY,
    'roll sealed, ring seed not made: no rings': NOT_READY,
    'ready: rings made, not open yet': /the last block this page verified is from before the opening/,
    'closed, shares not all in': /the last block this page verified is from after the close/,
    'closed, decrypting': /from after the close/,
    'tallied: the result is on the chain': /from after the close/,
    'failed during the ceremony': NOT_READY,
    'failed after the rings were made': /from after the close/,
  };
  for (const state of STATES.filter((item) => item.refusal !== null)) {
    const node = await nodeIn(state, { status: 'open' });
    const page = openPage(node);
    await upToTheKey(node, page);
    await rankAll(node, page);
    await page.$('review-button').fire('click');
    assert.match(page.$('error-box').textContent, expected[state.name], state.name);
    assert.equal(page.$('cast-button').disabled, true);
    assert.equal(page.session.pendingReceipt(), null);
    assert.equal(posts(node), 0, state.name);
  }
  // The other direction: the blocks say "inside the voting period", the node says anything but "open".
  for (const status of ['setup', 'ready', 'closed', 'tallied', 'failed', 'Open', '', null, 1, true, ['open'], { open: true }]) {
    const node = await nodeIn(STATES.find((item) => item.name === 'open'), { status });
    const session = await sessionFor(node, 0);
    await session.loadElection(node.id);
    assert.equal(session.votingPhase().open, false, JSON.stringify(status));
    await assert.rejects(session.prepare([0, 1, 2, 3]), FlowError);
    assert.equal(posts(node), 0);
  }
});

test('review: a key that is not on a closed roll is told so, in every state that has rings', async () => {
  for (const state of STATES.filter((item) => /is on the voter roll/.test(String(item.key)))) {
    const node = await nodeIn(state);
    const page = openPage(node);
    const { $, session } = page;
    await upToTheKey(node, page, null);
    $('new-password').value = PASSWORD;
    $('new-password-again').value = PASSWORD;
    await $('key-create-button').fire('click');
    assert.equal($('error-box').textContent, '');
    assert.match($('key-output').textContent, /This key is not on the voter roll of this election\. The voter roll of this election is closed: no key can be added to it any more/, state.name);
    await rankAll(node, page);
    await $('review-button').fire('click');
    assert.equal($('error-box').textContent, 'This key is not on the voter roll of this election.');
    assert.equal(session.pendingReceipt(), null);
    assert.equal(posts(node), 0);
  }
});

// -- 2. text from the node is text ------------------------------------------------------------------

const MARK = 'xss-marker';
const HOSTILE = [
  `<img src=x onerror=alert('${MARK}')>`,
  `"><script>alert("${MARK}")</script>`,
  `</textarea></title><svg onload=${MARK}>`,
  `javascript:alert(1)//${MARK}`,
  `&lt;b&gt;${MARK}&#x3c;script&#x3e; ${MARK}`,
];

// Explanations made by Python: the generated vectors of tallyview.test.mjs.
const EXPLANATIONS = (() => {
  const source = readFileSync(join(here, 'tallyview.test.mjs'), 'utf8');
  const begin = source.indexOf('const VECTORS = [');
  const end = source.indexOf('// END GENERATED VECTORS');
  assert.ok(begin > 0 && end > begin);
  const text = source.slice(begin + 'const VECTORS = '.length, end).trim().replace(/;$/, '').replace(/,\s*\]$/, ']');
  return new Map(JSON.parse(text).map((vector) => [vector.name, vector.obj]));
})();

function storedResultOf(obj) {
  const f = obj.facts;
  const tally = { ballots: f.ballots, condorcet_winner: f.condorcet_winner, details: {}, irv_winner: f.irv_winner, n_candidates: f.n_candidates, pairwise: f.pairwise, ranking: f.ranking, rule: f.rule, tie_broken: f.tie_broken, winner: f.winner, winners_agree: f.condorcet_winner === f.irv_winner };
  return {
    ballots: f.ballots, condorcet_winner: f.condorcet_winner, counted: f.ballots, irv_winner: f.irv_winner, mode: 'encrypted_ranking', note: null,
    pairwise: f.pairwise, rule: f.rule, spoiled: 0, tally, tie_seed: '00'.repeat(32), winner: f.winner,
    winners_differ: f.condorcet_winner !== null && f.irv_winner !== null && f.condorcet_winner !== f.irv_winner,
  };
}

/** Everything the stand-in document holds, checked: only known elements and attributes, strings only as text. */
function inspect(doc) {
  const TAGS = new Set(['a', 'body', 'button', 'caption', 'dd', 'div', 'dl', 'dt', 'h2', 'h3', 'h4', 'input', 'li', 'main', 'ol', 'p', 'span', 'table', 'tbody', 'td', 'textarea', 'th', 'thead', 'tr', 'ul']);
  const CLASSES = new Set(['candidate-name', 'check-word', 'check-verified', 'check-failed', 'check-unverified', 'facts', 'wins']);
  let text = '';
  for (const node of doc.everyElement()) {
    assert.ok(node instanceof FakeElement);
    assert.ok(TAGS.has(node.tagName), `the page made a <${node.tagName}>`);
    for (const [name, value] of Object.entries(node.attributes)) {
      if (doc.fixed.get(node.attributes.id) === node) continue; // an element of index.html: its attributes are the file's
      assert.ok(['id', 'class', 'type', 'scope'].includes(name), `the page set the attribute ${name}`);
      if (name === 'id') assert.match(value, /^(add|up|down|remove)-\d+$/);
      if (name === 'class') assert.ok(CLASSES.has(value), value);
      if (name === 'type') assert.equal(value, 'button');
      if (name === 'scope') assert.ok(value === 'col' || value === 'row');
    }
    for (const key of Object.keys(node)) {
      // No property a string could have been parsed through or run from.
      assert.ok(!/^(innerHTML|outerHTML|srcdoc|src|href|action|on[a-z]+)$/.test(key), `the page set ${key}`);
    }
    for (const child of node.children) assert.ok(child instanceof FakeElement, 'children are elements; strings go in as text');
    text += `\n${node.ownText}\n${typeof node.value === 'string' ? node.value : ''}`;
  }
  return text;
}

test('review: hostile text from the chain and the node reaches the page as text and as nothing else', async () => {
  const hostileNames = HOSTILE.slice(0, 4);
  const node = await FakeNode.create('ranked4', null, (config) => ({ ...config, title: HOSTILE[4] + HOSTILE[0], candidates: hostileNames }));
  const names = node.raw.config.candidates;
  // (Characters that change how a line reads without being seen, such as the right-to-left override, cannot
  // be in a title or a name at all: the definition is refused, as Python refuses it.)
  for (const invisible of ['\u202e', '\u200b', '\u0000', '\u0007', '\n']) {
    await assert.rejects(FakeNode.create('ranked4', null, (config) => ({ ...config, title: `Board${invisible}election` })), /control or invisible character/);
  }
  node.view = { status: `<i>${MARK}</i>` };
  const page = openPage(node);
  const { doc, $, session } = page;
  await upToTheKey(node, page, 1);

  // The title, the names and the node's own word for the status are on the page, character for character.
  const shown = $('election-output').textContent;
  assert.ok(shown.includes(node.raw.config.title));
  for (const name of names) assert.ok(shown.includes(name));
  assert.ok(shown.includes(`<i>${MARK}</i>`));
  for (let candidate = 0; candidate < names.length; candidate++) assert.equal($(`add-${candidate}`).textContent, `Add ${names[candidate]} to my ranking`);
  await rankAll(node, page);
  assert.ok($('ranking-status').textContent.includes(names[3]));
  assert.equal($('up-1').textContent, `Move ${names[1]} up`);

  // The review (the status is the node's lie, so the election is put back to "open" for it).
  node.view = {};
  await $('election-button').fire('click');
  await rankAll(node, page);
  await $('review-button').fire('click');
  assert.equal($('error-box').textContent, '');
  assert.ok($('review-output').textContent.includes(names[0]) && $('review-output').textContent.includes(node.raw.config.title));

  // Error texts of the node: its own sentence, its code, something that is no JSON at all.
  const answers = [
    [reply(400, { error: { code: `<b>${MARK}</b>`, message: HOSTILE[0].repeat(40) } }), HOSTILE[0].repeat(40).slice(0, 300)],
    [reply(500, `<html><body><script>${MARK}</script></body></html>`), 'the node did not answer with JSON'],
    [reply(200, { error: { code: 'x', message: HOSTILE[1] } }), HOSTILE[1]],
    [reply(200, { height: 1, data: { config: node.raw.config, election_id: `<u>${MARK}</u>` } }), "The node's answer is malformed: the node answered for another election"],
  ];
  for (const [answer, message] of answers) {
    const liar = { ...node, fetch: async (url, init) => (new URL(url).pathname === `/v1/elections/${node.id}` ? answer : node.fetch(url, init)) };
    const other = openPage(liar);
    other.$('genesis-file').files = [{ bytes: node.genesisBytes }];
    await other.$('connect-button').fire('click');
    other.$('election-id').value = node.id;
    await other.$('election-button').fire('click');
    assert.equal(other.$('error-box').textContent, message);
    assert.equal(other.$('error-box').children.length, 0, 'one text node, no elements');
    inspect(other.doc);
  }

  // The result and an explanation whose every sentence is hostile (its numbers are the proved result's,
  // so it is shown: the sentences are the node's and cannot be checked).
  const base = { ...EXPLANATIONS.get('three_way_borda'), candidates: names };
  const explanation = {
    ...base,
    sections: base.sections.map((section, k) => ({
      ...section,
      heading: `<h1 onclick=${MARK}>${k}</h1><script>${MARK}</script>`, // a heading is at most 80 characters
      paragraphs: section.paragraphs.map((text) => `${text} ${HOSTILE[0]}`),
      notes: section.notes.map((text) => `${text} ${HOSTILE[1]}`),
    })),
  };
  node.result = { ...storedResultOf(base), rule: `<s>${MARK}</s>` };
  node.state.set(STATE_KEYS.result(node.id), node.result);
  node.explanation = explanation;
  await node.addBlock([]);
  await $('result-button').fire('click');
  assert.equal($('error-box').textContent, '');
  assert.ok($('result-output').textContent.includes(`Winner: ${names[base.facts.winner]}.`));
  assert.ok($('result-output').textContent.includes(`Counting rule: <s>${MARK}</s>.`));
  assert.deepEqual($('result-head').children[0].children.slice(1).map((cell) => cell.textContent), names.map((name) => `over ${name}`));
  // That explanation is about a result with another counting rule than the hostile one on the chain: declined whole.
  assert.match($('explanation-output').textContent, /^The node's explanation is not shown\. .*It differs in: the counting rule\.$/);
  // With the result the explanation is about, it is laid out, hostile sentences and all.
  node.result = storedResultOf(base);
  node.state.set(STATE_KEYS.result(node.id), node.result);
  await node.addBlock([]);
  await $('result-button').fire('click');
  assert.equal($('error-box').textContent, '');
  const explained = $('explanation-output').textContent;
  assert.match(explained, /^This explanation comes from the node\./);
  assert.ok(explained.includes(HOSTILE[0]) && explained.includes(HOSTILE[1]), 'the hostile sentences are on the page, as text');
  assert.deepEqual($('explanation-output').children.filter((child) => child.tagName === 'h4').map((child) => child.textContent), explanation.sections.map((section) => section.heading));

  // An explanation from a file the voter chose goes the same way.
  $('explanation-file').files = [{ bytes: new TextEncoder().encode(JSON.stringify(explanation)) }];
  await $('result-button').fire('click');
  assert.equal($('error-box').textContent, '');
  assert.match($('explanation-output').textContent, /^This explanation comes from the file you chose\./);
  assert.ok($('explanation-output').textContent.includes(HOSTILE[0]));

  // A receipt file is data too: anything that is not exactly a receipt is refused whole.
  for (const receipt of [`{"format":"medivote-receipt","version":1,"election_id":"${HOSTILE[0]}","tx_id":"x","key_image":"y"}`, HOSTILE[1], '[]']) {
    $('receipt-file').files = [{ bytes: new TextEncoder().encode(receipt) }];
    await $('receipt-file').fire('change');
    assert.equal($('error-box').textContent, 'This is not a receipt file.');
  }

  // Now look at everything the page ever made.  The marker is there (the strings were shown) ...
  const everything = inspect(doc);
  assert.ok(everything.includes(MARK) && everything.includes(HOSTILE[0]) && everything.includes(HOSTILE[1]));
  // ... the inputs hold only what the voter or the page's own checked values put there ...
  for (const id of ['election-id', 'receipt-election', 'receipt-tx', 'receipt-image', 'node-address', 'registration-line']) {
    assert.ok(!$(id).value.includes(MARK) && !$(id).value.includes('<'), id);
  }
  // ... and nothing hostile went back to the node in an address or a body.
  for (const request of node.requests) assert.ok(!`${request.url}${request.body ?? ''}`.includes(MARK), request.url);
  assert.equal(session.hasKey, true);
});

test('review: no file the browser loads can parse or run a string', () => {
  const files = ['app.mjs', ...readdirSync(join(web, 'ui')).map((name) => `ui/${name}`), ...readdirSync(join(web, 'js', 'medivote')).map((name) => `js/medivote/${name}`)];
  assert.ok(files.length > 20);
  const sinks = [
    /\binnerHTML\b/, /\bouterHTML\b/, /insertAdjacent(HTML|Element|Text)/, /document\.write/, /\bDOMParser\b/, /createContextualFragment/, /\bsrcdoc\b/, /\beval\s*\(/, /new\s+Function\b/,
    /\bFunction\s*\(/, /set(Timeout|Interval)\(\s*['"`]/, /\bimport\s*\(/, /javascript:/i, /\.setAttributeNS\b/, /createElementNS/, /\.cloneNode\b/, /\bRange\b/, /setHTML/, /trustedTypes/,
  ];
  for (const name of files) {
    const source = readFileSync(join(web, name), 'utf8');
    const code = source.replace(/\/\*[\s\S]*?\*\//g, '').replace(/(^|[^:'"`])\/\/.*$/gm, '$1');
    for (const pattern of sinks) assert.ok(!pattern.test(code), `${name}: ${pattern}`);
    // Elements are made in one file, and attributes set in one place of it.
    if (name !== 'ui/dom.mjs') assert.ok(!/createElement|setAttribute|textContent|replaceChildren/.test(code), `${name} touches the document itself`);
  }
  const dom = readFileSync(join(web, 'ui', 'dom.mjs'), 'utf8');
  assert.equal(dom.match(/createElement\(/g).length, 1);
  assert.equal(dom.match(/setAttribute\(/g).length, 1);
  // What app.mjs hands to that one place as attributes: fixed names, never one that takes code or an address
  // (but for the download link, whose address is a blob: URL the page made itself).
  const app = readFileSync(join(web, 'app.mjs'), 'utf8');
  const attributeNames = new Set(Array.from(`${app}\n${dom}`.matchAll(/\{\s*((?:[a-z]+:\s*[^,{}]+,?\s*)+)\}/g)).flatMap((m) => Array.from(m[1].matchAll(/([a-z]+):/g), (k) => k[1])));
  for (const name of ['class', 'type', 'id', 'scope', 'href', 'download']) assert.ok(attributeNames.has(name), name);
  assert.equal(app.match(/href:/g).length, 1);
  assert.ok(app.includes("el(doc, 'a', '', { href: url, download: name })") && app.includes('const url = URL.createObjectURL('));
  assert.ok(!/\b(style|src|srcdoc|action|formaction|on[a-z]+):\s/.test(`${app}\n${dom}`.replace(/\/\/.*$/gm, '')));
});

// -- 3. the voter's key and password ------------------------------------------------------------------

test('review: the secret key and the password are never sent, shown, or put into an error', async () => {
  const node = await FakeNode.create('ranked5_truncation');
  const page = openPage(node);
  const { doc, $, session, downloads } = page;
  const voter = 4;
  const secret = secretOf(node, voter);
  const secretHex = scalarToHex(secret);
  const forms = [secretHex, secretHex.toUpperCase(), secret.toString(10), secret.toString(16), Buffer.from(secretHex, 'hex').toString('base64'), PASSWORD, encodeURIComponent(PASSWORD)];
  const leaks = (text, where) => {
    for (const form of forms) assert.ok(!text.includes(form), `${where} holds the secret key or the password`);
  };
  const lookEverywhere = (when) => {
    leaks(inspect(doc), `${when}: the page`);
    leaks(JSON.stringify(node.requests), `${when}: a request`);
    for (const file of downloads) leaks(new TextDecoder().decode(file.bytes), `${when}: a download`);
  };

  await upToTheKey(node, page, voter);
  assert.equal($('key-password').value, '', 'the password field is emptied as soon as it is read');
  lookEverywhere('key loaded');

  // Errors with the key in the page: a wrong password, a damaged file, a node that fails, a refused ballot.
  const file = await keyFileOf(node, voter);
  for (const [bytes, password] of [[file, 'the wrong password'], [file.slice(0, 50), PASSWORD], [new Uint8Array(0), PASSWORD]]) {
    $('key-file').files = [{ bytes }];
    $('key-password').value = password;
    await $('key-load-button').fire('click');
    assert.match($('error-box').textContent, /^The key file could not be opened: /);
    assert.equal($('key-password').value, '');
    lookEverywhere('a key file that does not open');
  }
  assert.equal(session.hasKey, true, 'a file that does not open leaves the key that was there');
  await $('add-0').fire('click');
  await $('add-3').fire('click');
  await $('review-button').fire('click');
  assert.equal($('error-box').textContent, '');
  lookEverywhere('reviewed');
  // The ballot itself: sealed and signed, and the only thing ever posted.
  $('confirm-final').checked = true;
  await $('confirm-final').fire('change');
  await $('cast-button').fire('click');
  assert.equal($('error-box').textContent, '');
  assert.equal(posts(node), 1);
  assert.equal(session.hasKey, false);
  assert.equal($('registration-line').value, '');
  lookEverywhere('cast');
  const sent = node.requests.filter((request) => request.method === 'POST');
  assert.deepEqual(Object.keys(JSON.parse(sent[0].body)), ['tx']);
  // Every request went to the one origin, without credentials in the address, and only GETs besides the cast.
  for (const request of node.requests) {
    const url = new URL(request.url);
    assert.equal(url.origin, ORIGIN);
    assert.equal(url.username + url.password + url.hash, '');
    assert.ok(request.method === 'GET' || (request.method === 'POST' && url.pathname === '/v1/txs'));
  }

  // A new key made in the page: the file holds it encrypted, the page shows the public half only.
  $('new-password').value = PASSWORD;
  $('new-password-again').value = PASSWORD;
  await $('key-create-button').fire('click');
  assert.equal($('error-box').textContent, '');
  assert.equal($('new-password').value + $('new-password-again').value, '');
  assert.equal(downloads.length, 1);
  const made = await VoterKey.decrypt(downloads[0].bytes, PASSWORD);
  assert.ok($('key-output').textContent.includes(made.publicHex));
  lookEverywhere('key made');
  assert.equal(JSON.stringify(made), `{"public":"${made.publicHex}"}`);
  assert.equal(String(made), `VoterKey(public=${made.publicHex})`);
  assert.deepEqual(Object.keys(made), ['publicKey'], 'the secret is in a private field: no property holds it');
  assert.deepEqual(Object.keys(session).sort(), ['client', 'election', 'genesis', 'receipt', 'ringChecks', 'rings']);
  // "Remove the key from this page" removes it, the registration line with it.
  await $('key-forget-button').fire('click');
  assert.equal(session.hasKey, false);
  assert.equal($('registration-line').value, '');
  assert.throws(() => session.registrationLine(), FlowError);

  // An error nobody foresaw says nothing of what it was about.
  assert.equal(explain(new TypeError(`cannot read ${secretHex}`)), 'Something went wrong in this page. Nothing was sent.');
  assert.equal(explain(new RangeError(PASSWORD)), 'Something went wrong in this page. Nothing was sent.');
});

// -- 4. work that was overtaken -------------------------------------------------------------------------

test('review: a ballot that was being built when the key, the ranking or the election changed is never cast', async () => {
  const node = await FakeNode.create('ranked4');
  const overtaken = /Something was changed while your ballot was being built/;

  // The session: each change, made while prepare() waits, throws the ballot away.
  const changes = [
    ['the key is removed', (session) => session.forgetKey()],
    ['the page discards the review', (session) => session.discardBallot()],
    ['a new key is made', (session) => session.createKey()],
    ['genesis is loaded again', (session) => session.loadGenesis(node.genesisBytes)],
  ];
  for (const [what, change] of changes) {
    const session = await sessionFor(node, 0);
    await session.loadElection(node.id);
    const building = session.prepare([0, 1, 2, 3]);
    change(session); // prepare() is waiting for the ballot's proofs
    await assert.rejects(building, (error) => error instanceof FlowError && overtaken.test(error.message), what);
    assert.equal(session.pendingReceipt(), null, what);
    await assert.rejects(session.cast(), (error) => error instanceof FlowError && error.message === 'Review your ballot first.', what);
  }
  {
    // Another key file is opened meanwhile: the finished ballot of the first key is not kept.
    const session = await sessionFor(node, 0);
    await session.loadElection(node.id);
    const other = await keyFileOf(node, 1);
    const building = session.prepare([0, 1, 2, 3]);
    await session.loadKey(other, PASSWORD);
    await assert.rejects(building, overtaken);
    assert.equal(session.pendingReceipt(), null);
    // ... and the election loaded again meanwhile, and a second review started while the first runs.
    const again = session.prepare([3, 2, 1, 0]);
    const loading = session.loadElection(node.id);
    await assert.rejects(again, overtaken);
    await loading;
    const first = session.prepare([0, 1, 2, 3]);
    const second = session.prepare([3, 2, 1, 0]);
    await assert.rejects(first, overtaken);
    const preview = await second;
    assert.deepEqual(preview.ranking, [3, 2, 1, 0]);
    assert.deepEqual(session.pendingReceipt(), { electionId: node.id, txId: preview.txId, keyImage: preview.keyImage });
  }
  assert.equal(posts(node), 0);

  // The page: the voter moves a candidate while "Building your ballot..." is shown.
  {
    const page = openPage(node);
    const { $, session } = page;
    await upToTheKey(node, page);
    await rankAll(node, page);
    const building = $('review-button').fire('click');
    await $('down-0').fire('click');
    await building;
    assert.match($('error-box').textContent, overtaken);
    assert.equal($('review-output').textContent, '', 'no review of a ranking that is no longer on the screen');
    assert.equal($('confirm-final').disabled, true);
    assert.equal($('cast-button').disabled, true);
    assert.equal(session.pendingReceipt(), null);
    // ... and presses "Remove the key from this page" while a ballot is being built.
    const second = $('review-button').fire('click');
    await $('key-forget-button').fire('click');
    await second;
    assert.match($('error-box').textContent, overtaken);
    assert.equal(session.hasKey, false);
    assert.equal(session.pendingReceipt(), null);
    assert.equal($('cast-button').disabled, true);
    await $('cast-button').fire('click', { evenIfDisabled: true });
    assert.equal(posts(node), 0, 'a removed key casts nothing');
  }

  // The page: a reviewed ballot does not outlive its review.  Changing the ranking after the review
  // clears the review AND the ballot; so does showing the result, which loads the election afresh.
  for (const after of ['down-0', 'result-button', 'election-button', 'key-forget-button']) {
    const page = openPage(node);
    const { $, session } = page;
    await upToTheKey(node, page);
    await rankAll(node, page);
    await $('review-button').fire('click');
    $('confirm-final').checked = true;
    await $('confirm-final').fire('change');
    assert.equal($('cast-button').disabled, false);
    assert.notEqual(session.pendingReceipt(), null);
    await $(after).fire('click');
    assert.equal(session.pendingReceipt(), null, after);
    assert.equal($('review-output').textContent, '', after);
    assert.equal($('confirm-final').checked, false, after);
    assert.equal($('cast-button').disabled, true, after);
    await $('cast-button').fire('click', { evenIfDisabled: true });
    assert.equal(posts(node), 0, after);
  }
});

test('review: an election that was loading when the node changed is not kept, and one step runs at a time', async () => {
  const node = await FakeNode.create('ranked4');
  const other = await FakeNode.create('ranked4');
  // A node whose answers about the election wait until the test lets them go.
  let release;
  const gate = new Promise((resolve) => {
    release = resolve;
  });
  let held = /^\/v1\/elections\//;
  const slow = async (url, init) => {
    if (held.test(new URL(url).pathname)) await gate;
    return node.fetch(url, init);
  };
  const session = new VotingSession({ fetch: (url, init) => (url.startsWith('https://other.example') ? other.fetch(url, init) : slow(url, init)) });
  session.loadGenesis(node.genesisBytes);
  await session.connect(ORIGIN);
  const loading = session.loadElection(node.id);
  session.loadGenesis(other.genesisBytes); // another chain, with other validators ...
  await session.connect('https://other.example'); // ... and its node
  release();
  await assert.rejects(loading, (error) => error instanceof FlowError && /was changed while this election was loading/.test(error.message));
  assert.equal(session.election, null, 'nothing checked under the first genesis file is kept under the second');
  assert.equal(session.rings, null);
  assert.equal(other.requests.filter((request) => request.url.includes('/rings/')).length, 0, 'the second node is not asked for the rings of the first load');

  // The page: while one step waits for the node, a press on another button does nothing at all.
  let releaseCheck;
  const checkGate = new Promise((resolve) => {
    releaseCheck = resolve;
  });
  const page = openPage({ ...node, fetch: async (url, init) => {
    if (/^\/v1\/txs\/[0-9a-f]{64}$/.test(new URL(url).pathname)) await checkGate;
    return node.fetch(url, init);
  } });
  const { $ } = page;
  await upToTheKey(node, page);
  await rankAll(node, page);
  await $('review-button').fire('click');
  $('confirm-final').checked = true;
  await $('confirm-final').fire('change');
  $('receipt-tx').value = 'ab'.repeat(32);
  $('receipt-image').value = '02' + 'cd'.repeat(32);
  const checking = $('check-button').fire('click');
  assert.equal($('cast-button').disabled, true, 'disabled while another step runs');
  $('confirm-final').checked = false;
  await $('confirm-final').fire('change');
  $('confirm-final').checked = true;
  await $('confirm-final').fire('change');
  assert.equal($('cast-button').disabled, true, 'ticking the box again does not enable it meanwhile');
  for (const id of ['cast-button', 'connect-button', 'election-button', 'key-load-button', 'key-create-button', 'review-button', 'result-button']) {
    await $(id).fire('click', { evenIfDisabled: true });
  }
  assert.equal(posts(node), 0, 'nothing was cast by a press that got past the disabled button');
  assert.equal($('check-output').textContent, 'Looking for your ballot...', 'the running step was not disturbed');
  releaseCheck();
  await checking;
  // The reviewed ballot is still the one on the screen, the box is ticked: now it can be cast.
  assert.equal($('cast-button').disabled, false);
  await $('cast-button').fire('click');
  assert.equal($('error-box').textContent, '');
  assert.equal(posts(node), 1);
});

// -- 5. the answer to the cast gets lost -----------------------------------------------------------------

test('review: when the answer to the cast is lost the voter keeps a receipt and a way on; a refusal gives no receipt', async () => {
  for (const arrives of [true, false]) {
    const node = await FakeNode.create('ranked4');
    let lose = true;
    const lossy = { ...node, fetch: async (url, init) => {
      if (init?.method !== 'POST' || !lose) return node.fetch(url, init);
      if (arrives) await node.fetch(url, init); // the node took the ballot; its answer never comes back
      throw new TypeError('network error');
    } };
    const page = openPage(lossy);
    const { $, session } = page;
    await upToTheKey(node, page);
    await rankAll(node, page);
    await $('review-button').fire('click');
    const receipt = session.pendingReceipt();
    $('confirm-final').checked = true;
    await $('confirm-final').fire('change');
    await $('cast-button').fire('click');
    // Not "sent", not "failed": the page says that it does not know, and what to do.
    assert.match($('error-box').textContent, /^the node could not be reached This page cannot tell from that whether your ballot is on the chain\. Its receipt is filled in at step 6/);
    assert.equal($('cast-status').textContent, '');
    assert.deepEqual([$('receipt-election').value, $('receipt-tx').value, $('receipt-image').value], [receipt.electionId, receipt.txId, receipt.keyImage]);
    assert.equal(session.hasKey, true, 'the key stays: the ballot may have to be sent again');
    assert.equal($('cast-button').disabled, false, 'and the same reviewed ballot can be sent again');
    lose = false;
    await $('check-button').fire('click');
    if (arrives) {
      assert.match($('check-output').textContent, /^Verified: your ballot is in block/);
      // Sending it again does no harm: the node says the key has voted, and the receipt is still there.
      await $('cast-button').fire('click');
      assert.equal($('error-box').textContent, 'this key has already voted');
      assert.equal($('receipt-tx').value, receipt.txId);
      assert.equal(node.ballots.length, 1);
    } else {
      assert.match($('check-output').textContent, /^The node does not know this transaction \(yet\)/);
      await $('cast-button').fire('click');
      assert.equal($('error-box').textContent, '');
      assert.match($('cast-status').textContent, /^Your ballot was sent and the node took it\./);
      assert.equal(session.hasKey, false);
      assert.equal(node.ballots.length, 1);
      await $('check-button').fire('click');
      assert.match($('check-output').textContent, /^Verified: your ballot is in block/);
    }
  }
  // The node answers, and its answer is "no" (this key voted before, from another page): the page says
  // what the node said and shows no receipt for a ballot the node says it did not take.
  const node = await FakeNode.create('ranked4');
  const castFrom = async (served) => {
    const page = openPage(served);
    await upToTheKey(node, page);
    await rankAll(node, page);
    await page.$('review-button').fire('click');
    const pending = page.session.pendingReceipt();
    page.$('confirm-final').checked = true;
    await page.$('confirm-final').fire('change');
    await page.$('cast-button').fire('click');
    return { page, pending };
  };
  const first = await castFrom(node);
  assert.match(first.page.$('cast-status').textContent, /^Your ballot was sent and the node took it\./);
  const again = await castFrom(node);
  assert.equal(again.page.$('error-box').textContent, 'this key has already voted');
  assert.deepEqual([again.page.$('receipt-tx').value, again.page.$('receipt-image').value], ['', '']);
  assert.notEqual(again.pending.txId, first.page.$('receipt-tx').value, 'it was another ballot of the same key');
  assert.equal(node.ballots.length, 1);
  // A fault of the node, or an answer that cannot be read, says nothing about the ballot: receipt and a way on.
  for (const answer of [() => reply(500, { error: { code: 'internal', message: 'internal error' } }), () => reply(200, 'not JSON'), () => reply(400, 'not JSON')]) {
    const other = await FakeNode.create('ranked4');
    const faulty = { ...other, fetch: async (url, init) => (init?.method === 'POST' ? answer() : other.fetch(url, init)) };
    const page = openPage(faulty);
    await upToTheKey(other, page);
    await rankAll(other, page);
    await page.$('review-button').fire('click');
    const pending = page.session.pendingReceipt();
    page.$('confirm-final').checked = true;
    await page.$('confirm-final').fire('change');
    await page.$('cast-button').fire('click');
    assert.match(page.$('error-box').textContent, /This page cannot tell from that whether your ballot is on the chain\. Its receipt is filled in at step 6/);
    assert.equal(page.$('receipt-tx').value, pending.txId);
    assert.equal(page.session.hasKey, true);
  }
});

// -- 6. a browser without random numbers or without crypto.subtle ----------------------------------------

test('review: without crypto.getRandomValues or crypto.subtle the page does nothing and says why', async () => {
  const real = globalThis.crypto;
  const subtleWithout = (name) => new Proxy(real.subtle, { get: (target, key) => (key === name ? undefined : Reflect.get(target, key).bind?.(target) ?? Reflect.get(target, key)) });
  const platforms = [
    ['no crypto at all', {}, /no secure random number generator \(crypto\.getRandomValues\)/],
    ['crypto is null', { crypto: null }, /no secure random number generator/],
    ['no getRandomValues', { crypto: { subtle: real.subtle } }, /no secure random number generator/],
    ['getRandomValues is not a function', { crypto: { getRandomValues: 4, subtle: real.subtle } }, /no secure random number generator/],
    // What a browser gives a page loaded over plain http from another machine: random numbers, no subtle.
    ['plain http, not localhost', { isSecureContext: false, crypto: { getRandomValues: (array) => real.getRandomValues(array) } }, /does not give it its cryptography \(crypto\.subtle\).*only to pages loaded over https, or from this computer itself \(localhost\)\. That is the case here: this page was not loaded over a secure address\. Open this page over https/],
    ['subtle is null', { crypto: { getRandomValues: (array) => real.getRandomValues(array), subtle: null } }, /does not give it its cryptography \(crypto\.subtle\)/],
    ['subtle cannot verify', { crypto: { getRandomValues: (array) => real.getRandomValues(array), subtle: subtleWithout('verify') } }, /crypto\.subtle/],
    ['subtle cannot decrypt', { crypto: { getRandomValues: (array) => real.getRandomValues(array), subtle: subtleWithout('decrypt') } }, /crypto\.subtle/],
    ['a crypto that throws when looked at', Object.defineProperty({}, 'crypto', { get: () => { throw new Error('no'); } }), /no secure random number generator/],
  ];
  const node = await FakeNode.create('ranked4');
  const file = await keyFileOf(node, 0);
  for (const [name, platform, reason] of platforms) {
    assert.match(platformProblem(platform), reason, name);
    assert.match(platformProblem(platform), /^This page does nothing/, name);

    // The page: the reason in the alert box, every button dead, no request made.
    const page = openPage(node, { platform });
    const { $, session } = page;
    assert.match($('error-box').textContent, reason, name);
    const before = node.requests.length;
    $('genesis-file').files = [{ bytes: node.genesisBytes }];
    $('election-id').value = node.id;
    $('key-file').files = [{ bytes: file }];
    $('key-password').value = PASSWORD;
    $('new-password').value = PASSWORD;
    $('new-password-again').value = PASSWORD;
    for (const id of ['connect-button', 'election-button', 'key-load-button', 'key-create-button', 'key-forget-button', 'review-button', 'cast-button', 'receipt-download-button', 'check-button', 'result-button']) {
      assert.equal($(id).disabled, true, `${name}: ${id}`);
      await $(id).fire('click', { evenIfDisabled: true });
    }
    assert.equal(node.requests.length, before, name);
    assert.equal(session.hasKey, false, name);
    assert.equal(page.downloads.length, 0, name);
    assert.match($('error-box').textContent, reason, 'the reason stays on the page');

    // The session refuses by itself too, with the reason (not with "wrong password", not with a TypeError).
    const says = (error) => error instanceof FlowError && reason.test(error.message);
    assert.throws(() => session.createKey(), says, name);
    await assert.rejects(session.loadKey(file, PASSWORD), says, name);
    await assert.rejects(session.exportKey(PASSWORD, PASSWORD), says, name);
    await assert.rejects(session.prepare([0, 1, 2, 3]), says, name);
    assert.equal(session.hasKey, false);
  }
  // A browser that has both: no complaint, and the page works (every other test here).
  assert.equal(platformProblem(), '');
  assert.equal(platformProblem(globalThis), '');
  assert.equal(platformProblem({ isSecureContext: true, crypto: real }), '');
  const page = openPage(node);
  assert.equal(page.$('error-box').textContent, '');
  assert.equal(page.$('connect-button').disabled, false);
});

test('review: what the modules below the page say without crypto.subtle is not the reason (why the page checks first)', async () => {
  // Under the page, a missing crypto.subtle surfaces as "wrong password or damaged file": true of neither.
  const node = await FakeNode.create('ranked4');
  const file = await keyFileOf(node, 0);
  const descriptor = Object.getOwnPropertyDescriptor(globalThis, 'crypto');
  const real = globalThis.crypto;
  Object.defineProperty(globalThis, 'crypto', { configurable: true, value: { getRandomValues: (array) => real.getRandomValues(array) } });
  let message;
  try {
    assert.equal(globalThis.crypto.subtle, undefined);
    await VoterKey.decrypt(file, PASSWORD).catch((error) => {
      message = error.message;
    });
    // The page-level check sees the same global and stops everything before that can be said.
    assert.match(platformProblem(), /crypto\.subtle/);
    const session = new VotingSession({ fetch: node.fetch });
    await assert.rejects(session.loadKey(file, PASSWORD), (error) => error instanceof FlowError && /crypto\.subtle/.test(error.message) && !/password/.test(error.message.replace('open or save a key file', '')));
  } finally {
    Object.defineProperty(globalThis, 'crypto', descriptor);
  }
  assert.equal(globalThis.crypto, real);
  assert.match(String(message), /wrong password|could not|damaged|failed/i);
});

// -- 7. randomness ---------------------------------------------------------------------------------------

test('review: every random number comes from crypto.getRandomValues; Math.random is never called', async () => {
  // In the source: one place draws random bytes, and nothing names another source.
  const files = ['app.mjs', ...readdirSync(join(web, 'ui')).map((name) => `ui/${name}`), ...readdirSync(join(web, 'js', 'medivote')).map((name) => `js/medivote/${name}`)];
  const drawing = [];
  for (const name of files) {
    const code = readFileSync(join(web, name), 'utf8').replace(/\/\*[\s\S]*?\*\//g, '').replace(/(^|[^:'"`])\/\/.*$/gm, '$1');
    assert.ok(!/Math\s*\.\s*random|Math\[|randomUUID|Date\.now|performance\.now|new Date\(\s*\)/.test(code), `${name} names another source of unpredictability`);
    if (/getRandomValues\s*\(/.test(code)) drawing.push(name);
  }
  assert.deepEqual(drawing, ['js/medivote/group.mjs']);

  // Running: a whole vote with Math.random and the clock booby-trapped, and the generator counted.
  const node = await FakeNode.create('ranked4');
  const file = await keyFileOf(node, 2);
  const mathRandom = Math.random;
  const real = globalThis.crypto.getRandomValues;
  let draws = 0;
  let bytes = 0;
  Math.random = () => {
    throw new Error('Math.random was called');
  };
  globalThis.crypto.getRandomValues = function counted(array) {
    draws += 1;
    bytes += array.byteLength;
    return real.call(globalThis.crypto, array);
  };
  try {
    const session = new VotingSession({ fetch: node.fetch });
    session.loadGenesis(node.genesisBytes);
    await session.connect(ORIGIN);
    await session.loadElection(node.id);
    assert.equal(draws, 0, 'reading the chain draws nothing');
    const made = session.createKey();
    assert.ok(draws >= 1 && bytes >= 32, 'a new key is drawn from the generator');
    const afterKey = draws;
    const exported = await session.exportKey(PASSWORD, PASSWORD, SMALL);
    assert.ok(draws >= afterKey + 2, 'a salt and a nonce for the key file');
    assert.equal((await VoterKey.decrypt(exported, PASSWORD)).publicHex, made.publicHex);
    await session.loadKey(file, PASSWORD);
    const afterLoad = draws;
    await session.prepare([0, 1, 2, 3]);
    assert.ok(draws > afterLoad, 'the ballot draws its randomness from the generator');
    await session.cast();
    assert.equal(posts(node), 1);
  } finally {
    Math.random = mathRandom;
    globalThis.crypto.getRandomValues = real;
  }

  // A generator that fails, or is gone when the key is to be made: no key, no fallback.
  const broken = globalThis.crypto.getRandomValues;
  globalThis.crypto.getRandomValues = () => {
    throw new Error('the generator failed');
  };
  try {
    const session = new VotingSession({ fetch: node.fetch });
    assert.throws(() => session.createKey());
    assert.equal(session.hasKey, false);
  } finally {
    globalThis.crypto.getRandomValues = broken;
  }
});

// -- 8. a node that lies about the ring -----------------------------------------------------------------

test('review: the ring a ballot is signed over is the one a state proof fixes, whatever the node hands out', async () => {
  const node = await FakeNode.create('ranked4');
  assert.equal(node.rings.length, 2);
  const genesis = Genesis.decode(node.genesisBytes);
  const json = async (response) => JSON.parse(await response.text());
  /** A node whose answers pass through `lie(pathname, searchParams, body)`. */
  const lying = (lie) => ({
    ...node,
    fetch: async (url, init) => {
      const response = await node.fetch(url, init);
      if (!response.ok) return response;
      const { pathname, searchParams } = new URL(url);
      return reply(200, (await lie(pathname, searchParams, await json(response))) ?? (await json(await node.fetch(url, init))));
    },
  });
  const ring1 = STATE_KEYS.ring(node.id, 1);
  const ring0 = STATE_KEYS.ring(node.id, 0);
  const members = (index) => node.rings[index].map((key) => key.toHex());
  const swap = (list) => [list[1], list[0], ...list.slice(2)];
  const lies = {
    // Ring 1 handed out as ring 0, with ring 1's real proof: the proof is for another state key.
    'the other ring with its real proof': (pathname, query, body) => {
      if (pathname.endsWith('/rings/0')) return { ...body, data: { ...body.data, members: members(1) } };
      if (pathname === '/v1/state' && query.get('key') === ring0) return { ...body, proof: node.stateProof(ring1), value: members(1) };
      return null;
    },
    // The same, with the proof relabelled to the key that was asked for: it no longer leads to the root.
    'the other ring, its proof relabelled': (pathname, query, body) => {
      if (pathname.endsWith('/rings/0')) return { ...body, data: { ...body.data, members: members(1) } };
      if (pathname === '/v1/state' && query.get('key') === ring0) return { ...body, proof: { ...node.stateProof(ring1), key: ring0 } };
      return null;
    },
    // The real members in another order (a ring signature is over the ring in order).
    'the ring reordered': (pathname, query, body) => (pathname.endsWith('/rings/0') ? { ...body, data: { ...body.data, members: swap(body.data.members) } } : null),
    // The reordered ring with a proof whose value was changed to match.
    'the ring reordered, the proof value too': (pathname, query, body) => {
      if (pathname.endsWith('/rings/0')) return { ...body, data: { ...body.data, members: swap(body.data.members) } };
      if (pathname === '/v1/state' && query.get('key') === ring0) {
        const proof = node.stateProof(ring0);
        return { ...body, proof: { ...proof, value: Buffer.from(JSON.stringify(swap(members(0)))).toString('hex') } };
      }
      return null;
    },
    // A proof under a state root that no block the validators signed has.
    'a proof at a height the node has no signed block for': (pathname, query, body) => (pathname === '/v1/state' && query.get('key') === ring0 ? { ...body, height: body.height + 50 } : null),
    // A ring of the node's own making, announced with its size.
    'a smaller ring, announced as such': (pathname, query, body) => {
      if (pathname === `/v1/elections/${node.id}`) return { ...body, data: { ...body.data, ring_sizes: [2, body.data.ring_sizes[1]] } };
      if (pathname.endsWith('/rings/0')) return { ...body, data: { ...body.data, members: body.data.members.slice(0, 2) } };
      return null;
    },
  };
  for (const [name, lie] of Object.entries(lies)) {
    const liar = lying(lie);
    for (const voter of [0, node.raw.voter_secrets.length - 1]) {
      const session = await sessionFor(liar, voter);
      await assert.rejects(session.loadElection(node.id), (error) => error instanceof FlowError || error instanceof ChainError || /not be reached|no block|not found/.test(error.message), name);
      assert.equal(session.rings, null, name);
      await assert.rejects(session.prepare([0, 1, 2, 3]), FlowError, name);
    }
    assert.equal(posts(node), 0, name);
  }

  // What a lying node CAN do is withhold: announce fewer rings than the chain has.  A voter of a hidden ring is
  // told the key is not on the roll and sends nothing; a voter of a shown ring signs over the real ring.
  const hiding = lying((pathname, query, body) => (pathname === `/v1/elections/${node.id}` ? { ...body, data: { ...body.data, ring_sizes: body.data.ring_sizes.slice(0, 1) } } : null));
  let hidden = 0;
  for (let voter = 0; voter < node.raw.voter_secrets.length; voter++) {
    const session = await sessionFor(hiding, voter);
    await session.loadElection(node.id);
    const eligible = session.eligibility();
    const inRingZero = node.rings[0].some((key) => key.toHex() === new VoterKey(secretOf(node, voter)).publicHex);
    assert.equal(eligible.onRoll, inRingZero);
    if (!inRingZero) {
      hidden += 1;
      await assert.rejects(session.prepare([0, 1, 2, 3]), (error) => error instanceof FlowError && /not on the voter roll/.test(error.message));
    }
  }
  assert.ok(hidden >= 2);
  assert.equal(posts(node), 0);

  // And the client's own word for a ring it could not prove is "not verified", which builds no ballot.
  const silent = new NodeClient(ORIGIN, { genesis, fetch: lying((pathname, query, body) => (pathname === '/v1/state' ? { ...body, proof: null, value: null } : null)).fetch });
  const unproved = await silent.ring(node.id, 0);
  assert.equal(unproved.checks[0].ok, null);
});
