// Tests of the website (web/index.html, site.mjs, site/, site.css): its
// screens on a stand-in document (page_dom.mjs) and the practice chain, the
// parts under them, and what the files may and may not hold.  A whole
// election against a real node is tests/integration/test_site_against_node.py.

import assert from 'node:assert/strict';
import { readFileSync, readdirSync } from 'node:fs';
import { dirname, join } from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { canonicalBytes, fromHex, toHex } from '../js/medivote/codec.mjs';
import { ElectionConfig, TrusteeInfo } from '../js/medivote/election.mjs';
import { Point } from '../js/medivote/group.mjs';
import { VoterKey } from '../js/medivote/keyfile.mjs';
import { RollEntry } from '../js/medivote/roll.mjs';
import { NEEDS_ID, SCREENS, startSite } from '../site.mjs';
import { parseRoute, readConfig, routeTo } from '../site/core.mjs';
import { firstChoices, fitsOnALine, headToHeadWinner, instantRunoff, middleVoter, pairwiseMatrix, recount } from '../site/count.mjs';
import { LIBRARY, libraryRankings, rankingsOnALine, threeWays } from '../site/pictures.mjs';
import { PracticeNode } from '../site/practice.mjs';
import { RoleKey, electionCreateTx, makeTransportKey } from '../site/roles.mjs';
import { TrusteeWork, trusteeDoor } from '../site/trustee.mjs';
import { agreement } from '../site/views_read.mjs';
import { localInputValue, msFromLocalInput, parseRegistrations, parseTrustees, sortRegistrations } from '../site/views_organize.mjs';
import { ordinal, sayRanking, shuffled } from '../site/views_vote.mjs';
import { LIMITS, RULES, fromNow, listed, plural, shortHex, when } from '../site/words.mjs';
import { PageDocument, Reader } from './page_dom.mjs';

const web = join(dirname(fileURLToPath(import.meta.url)), '..');
const file = (...path) => readFileSync(join(web, ...path), 'utf8');
const HTML = file('index.html');
const CSS = file('site.css');
const withoutComments = (source) => source.replace(/\/\*[\s\S]*?\*\//g, '').replace(/(^|[^:'"`])\/\/.*$/gm, '$1');
const SCRIPTS = new Map(['main.mjs', 'site.mjs', ...readdirSync(join(web, 'site')).map((name) => `site/${name}`)].map((name) => [name, withoutComments(file(name))]));
const PASSWORD = 'a long test password';
const SMALL = { scryptN: 1024 };

/** A visit to the site.  `answer(url)` may stand in for a file or a node. */
async function visit({ address = '', answer = null, ...environment } = {}) {
  const doc = new PageDocument(HTML);
  const reader = new Reader(doc, {
    origin: 'https://node.example',
    fetch: async (url, options) => {
      const special = await answer?.(String(url), options);
      if (special !== undefined && special !== null) return special;
      if (/^https?:/.test(url)) throw new TypeError('no such node');
      return new Response(file(url));
    },
    ...environment,
  });
  reader.address = address;
  reader.site = await startSite(doc, reader.environment);
  await reader.settled();
  return reader;
}
async function practising(options) {
  const reader = await visit(options);
  await reader.press('Try a practice election');
  reader.id = (slug) => reader.site.practice.slugs.get(slug);
  return reader;
}
const reviewed = (reader) => reader.until(() => reader.buttons('Cast my ballot').length === 1, 'the ballot to be made');

// -- the files -------------------------------------------------------------------------------------------

test('files: the same strict policy as the plain page, one script, one style sheet, nothing inline', () => {
  const policy = (html) => /<meta http-equiv="Content-Security-Policy" content="([^"]*)">/.exec(html)[1];
  assert.equal(policy(HTML), policy(file('plain.html')));
  const html = HTML.replace(/<!--[\s\S]*?-->/g, '');
  assert.deepEqual(html.match(/<script[^>]*>/g), ['<script type="module" src="main.mjs">']);
  assert.deepEqual(html.match(/<link[^>]*>/g), ['<link rel="stylesheet" href="site.css">']);
  assert.ok(HTML.indexOf('Content-Security-Policy') < HTML.indexOf('<link'));
  assert.ok(!/<style|\sstyle\s*=|\son[a-z]+\s*=|<(iframe|object|embed|img|form|base)\b|https?:\/\/(?!node\.example)/i.test(html));
  assert.ok(/<html lang="en">/.test(HTML) && /name="viewport" content="width=device-width, initial-scale=1"/.test(HTML));
  assert.ok(!/user-scalable|maximum-scale/.test(HTML), 'the page can be enlarged');
});

test('files: no markup from strings, no storage, no address of another site, and one way to the network', () => {
  const never = [
    /innerHTML|outerHTML|insertAdjacentHTML|document\.write|DOMParser|createContextualFragment|srcdoc/, /\beval\s*\(|new Function|setTimeout\s*\(\s*['"`]/,
    /localStorage|sessionStorage|indexedDB|\.cookie|caches\.|serviceWorker|sendBeacon|WebSocket|XMLHttpRequest|EventSource|postMessage/, /console\.|window\.open/, /https?:\/\/(?!practice\.invalid|NODE:PORT|127\.0\.0\.1)/,
  ];
  for (const [name, code] of SCRIPTS) {
    for (const pattern of never) assert.ok(!pattern.test(code), `${name}: ${pattern}`);
    if (name !== 'site.mjs') assert.ok(!/clipboard|globalThis\.fetch|\bwindow\b|\blocation\b/.test(code.replace(/its location/g, '')), `${name} reaches for the browser itself`);
    for (const [, from] of code.matchAll(/from '([^']+)'/g)) assert.ok(/^\.\.?\/[\w./-]+\.mjs$/.test(from) && !from.includes('tests'), `${name} imports ${from}`);
  }
  // Text is only ever set as text, in one place (and in the announcer).
  for (const [name, code] of SCRIPTS) if (!['site/dom.mjs', 'site.mjs', 'site/core.mjs'].includes(name)) assert.ok(!/createElement|\.append\(document|textContent\s*=/.test(code), `${name} makes elements itself`);
});

test('files: gold is the only colour, and nothing in the style sheet is loaded', () => {
  assert.ok(!/@import|url\(/i.test(CSS));
  const colours = CSS.replace(/\/\*[\s\S]*?\*\//g, '').match(/#[0-9a-f]{6}\b/gi);
  assert.ok(colours.length > 10);
  for (const colour of colours) {
    const [r, g, b] = [1, 3, 5].map((at) => parseInt(colour.slice(at, at + 2), 16));
    const spread = Math.max(r, g, b) - Math.min(r, g, b);
    // Nearly grey, or yellow: red and green together well above blue.  No red, no blue.
    assert.ok(spread <= 16 || (r >= g && g > b && r - g < 60), `${colour} is ink, paper or gold`);
  }
  assert.ok(!/\b(red|blue|navy|crimson|green)\b/i.test(CSS.replace(/\/\*[\s\S]*?\*\//g, '')));
  assert.ok(/prefers-reduced-motion/.test(CSS) && /prefers-color-scheme: dark/.test(CSS) && /:focus-visible/.test(CSS) && /forced-colors/.test(CSS));
});

/** Contrast of two colours as WCAG 2 defines it. */
function contrast(a, b) {
  const light = (hex) => {
    const [r, g, bl] = [1, 3, 5].map((at) => parseInt(hex.slice(at, at + 2), 16) / 255).map((c) => (c <= 0.03928 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4));
    return 0.2126 * r + 0.7152 * g + 0.0722 * bl;
  };
  const [high, low] = [light(a), light(b)].sort((x, y) => y - x);
  return (high + 0.05) / (low + 0.05);
}

test('files: every text colour can be read on every ground, light and dark', () => {
  const block = (start) => Object.fromEntries([...CSS.slice(CSS.indexOf(start)).split('}')[0].matchAll(/--([\w-]+):\s*(#[0-9a-f]{6})/gi)].map(([, name, value]) => [name, value]));
  const light = block(':root {');
  const dark = { ...light, ...block(':root[data-theme="dark"] {') };
  assert.deepEqual(block(':root:not([data-theme="light"]) {'), block(':root[data-theme="dark"] {'), 'the two ways to dark are the same');
  for (const theme of [light, dark]) {
    for (const ground of ['paper', 'ground', 'gold-tint']) {
      assert.ok(contrast(theme.ink, theme[ground]) >= 7, `ink on ${ground}`);
      assert.ok(contrast(theme.soft, theme[ground]) >= 4.5, `soft on ${ground}`);
    }
    assert.ok(contrast(theme['on-gold'], theme.gold) >= 7);
  }
});

// -- the parts -------------------------------------------------------------------------------------------

test('addresses: screens and elections go in and come out the same', () => {
  const id = 'ab'.repeat(32);
  assert.deepEqual(parseRoute(''), { name: 'home', id: null });
  assert.deepEqual(parseRoute('#vote-' + id), { name: 'vote', id });
  assert.deepEqual(parseRoute('#organize-new'), { name: 'organize-new', id: null });
  assert.deepEqual(parseRoute(routeTo('election', id)), { name: 'election', id });
  assert.equal(parseRoute('#vote-' + id.toUpperCase()).id, null);
  assert.equal(parseRoute('#' + 'x'.repeat(500)).name.length, 40);
});

test('settings: a good site.json is read, and anything odd in it is left out', () => {
  const good = { version: 1, operator: { name: 'A club', describes_itself: 'a club' }, source: 'https://example.org/code', network: { name: 'N', genesis: 'genesis.json', genesis_hash: 'cd'.repeat(32), node: '' } };
  assert.deepEqual(readConfig(good), { operator: { name: 'A club', describesItself: 'a club' }, source: 'https://example.org/code', network: { name: 'N', genesis: 'genesis.json', genesisHash: 'cd'.repeat(32), node: '' } });
  const empty = { operator: null, source: null, network: null };
  for (const odd of [null, undefined, 7, 'text', [], {}]) assert.deepEqual(readConfig(odd), empty);
  for (const network of [{ ...good.network, genesis_hash: 'short' }, { ...good.network, genesis: 'https://elsewhere.example/genesis.json' }, { ...good.network, genesis: '../genesis.json' }, 'x']) assert.equal(readConfig({ ...good, network }).network, null);
  assert.equal(readConfig({ ...good, source: 'javascript:alert(1)' }).source, null);
  assert.equal(readConfig(JSON.parse(file('site.json'))).operator.name, 'The Median');
  assert.equal(readConfig(JSON.parse(file('site.json'))).network, null, 'no network is named until an operator does it');
});

test('counting: the library example really gives three winners, and the middle voter picks the head-to-head one', () => {
  const rankings = libraryRankings();
  const { first, plurality, matrix, headToHead, runoff } = threeWays(rankings, 5);
  assert.deepEqual([first, plurality, headToHead, runoff.winner], [[9, 3, 7, 5, 7], 0, 2, 4]);
  assert.equal(LIBRARY.labels[middleVoter(first).choice], '8 PM');
  assert.ok(fitsOnALine(rankings, 5) && !fitsOnALine([[0, 2, 1]], 3) && matrix[2][0] === 19);
});

test('counting: on a line the middle voter always gets the head-to-head winner', () => {
  let seed = 7;
  const next = (n) => (seed = (seed * 1103515245 + 12345) % 2147483648) % n;
  for (let round = 0; round < 300; round++) {
    const counts = Array.from({ length: 5 }, () => next(8));
    const middle = middleVoter(counts);
    const rankings = rankingsOnALine(counts);
    if (rankings.length > 0) assert.ok(fitsOnALine(rankings, 5));
    if (middle !== null && rankings.length % 2 === 1) assert.equal(headToHeadWinner(pairwiseMatrix(rankings, 5)), middle.choice, String(counts));
  }
});

test('counting: runoffs drop the last choice, use earlier rounds for ties, and stop where the chain would draw lots', () => {
  const run = (rankings, n) => instantRunoff(rankings, n);
  assert.deepEqual(run([[0], [0], [1]], 3).winner, 0);
  assert.equal(run([[0, 1], [0, 1], [1, 0], [1, 0]], 2).undecided, true);
  assert.deepEqual(run([], 3), { rounds: [], winner: null, undecided: false });
  assert.deepEqual(firstChoices([[2], [], [2, 1]], 3), [0, 0, 2]);
  const result = { pairwise: pairwiseMatrix([[0], [0], [1]], 2), condorcet_winner: 0, irv_winner: 0, winner: 0, counted: 3, rule: 'condorcet_irv' };
  assert.equal(recount([[0], [0], [1]], result, 2).same, true);
  assert.equal(recount([[1], [0], [1]], result, 2).same, false);
});

test('words: what the result says about the two ways of counting', () => {
  const names = ['A', 'B', 'C'];
  const say = (winner, condorcet_winner, irv_winner) => agreement({ winner, condorcet_winner, irv_winner }, names);
  assert.equal(say(0, 0, 0), 'A beats every other choice one to one. An instant runoff picks it too.');
  assert.match(say(0, 0, 1), /would pick B\. The rule for this election was fixed before anyone voted\.$/);
  assert.match(say(1, null, 1), /^No choice beats all the others one to one\. B wins the instant runoff/);
  assert.match(say(1, 0, 1), /B wins the instant runoff, which decides here/);
  assert.match(say(2, 0, null), /never opens a single ranking\. This election's own rule picks C\.$/);
  assert.equal(listed(['a', 'b', 'c']), 'a, b and c');
  assert.equal(plural(1, 'voter') + plural(1200, 'voter'), '1 voter1,200 voters');
  assert.equal(shortHex('0123456789abcdef0123'), '012345…ef0123');
  assert.equal(fromNow(7200000, 0), 'in 2 hours');
  assert.equal(when(-1), 'an unknown time');
  assert.match(when(1800000000000), /2027.*[A-Z]/);
  assert.deepEqual([1, 2, 3, 11, 12, 13, 21, 22, 63].map(ordinal), ['first', 'second', 'third', '11th', '12th', '13th', '21st', '22nd', '63rd']);
  assert.equal(sayRanking({ n: 3, ranked: [2, 0] }, names), 'Your ranking: 1, C; 2, A. 1 choice not ranked.');
});

test('random order: every order can come out, and nothing is lost', () => {
  const seen = new Set();
  for (let i = 0; i < 400; i++) seen.add(shuffled([0, 1, 2]).join(''));
  assert.equal(seen.size, 6);
  assert.deepEqual(shuffled(Array.from({ length: 64 }, (_, i) => i)).sort((a, b) => a - b), Array.from({ length: 64 }, (_, i) => i));
});

test('organizer: dates, trustee lines and registration lines are read strictly', async () => {
  const ms = Date.UTC(2027, 5, 1, 15, 30);
  assert.equal(msFromLocalInput(localInputValue(ms)), ms);
  for (const odd of ['', '2027-06-01', 'tomorrow']) assert.throws(() => msFromLocalInput(odd), /date and the time/);
  assert.throws(() => parseTrustees('{"name":"A"}'), /Trustee line 1/);
  assert.equal(parseTrustees('  \n').length, 0);

  const election = fromHex('11'.repeat(32));
  const other = fromHex('22'.repeat(32));
  const [a, b, c] = [VoterKey.generate(), VoterKey.generate(), VoterKey.generate()];
  const negated = { ...JSON.parse(a.registrationLine(election)) };
  negated.public = (negated.public.startsWith('02') ? '03' : '02') + negated.public.slice(2);
  const text = [a.registrationLine(election), b.registrationLine(other), 'nonsense', a.registrationLine(election), JSON.stringify(negated), c.registrationLine(election)].join('\n');
  const items = parseRegistrations(text);
  assert.equal(items.length, 6);
  const sorted = await sortRegistrations(items, election, [c.publicHex]);
  assert.deepEqual(sorted.good.map((entry) => entry.public.toHex()), [a.publicHex]);
  assert.equal(sorted.already, 2); // the same line twice, and one who is on the list
  assert.deepEqual(sorted.problems.map((line) => line.slice(0, 6)), ['Line 2', 'Line 3', 'Line 5']);
  // A list in one piece, as the command line program writes it, is read too.
  assert.ok(parseRegistrations(`[${a.registrationLine(election)},${b.registrationLine(election)}]`).every((item) => item.entry instanceof RollEntry));
});

test('role keys: a file opens only as the kind it is, and with its password', async () => {
  const key = await RoleKey.generate('registrar');
  const bytes = await key.encrypt(PASSWORD, SMALL);
  assert.equal((await RoleKey.decrypt(bytes, PASSWORD, 'registrar')).publicHex, key.publicHex);
  await assert.rejects(RoleKey.decrypt(bytes, PASSWORD, 'admin'), /this step needs one of the kind "admin"/);
  await assert.rejects(RoleKey.decrypt(bytes, 'another password', 'registrar'), /wrong password/);
  assert.ok(!JSON.stringify(key).includes('seed') && !Object.keys(key).some((name) => /seed|secret/.test(name)));
});

test('practice: the recorded chain is whole, and a tampered one is caught by the ordinary checks', async () => {
  const data = JSON.parse(file('practice', 'chain.json'));
  const node = await PracticeNode.create(data);
  assert.equal(node.slugs.size, 7);
  await assert.rejects(PracticeNode.create({ ...data, format: 'x' }), /not a practice chain/);
  const reader = await practising({ answer: (url) => (url === 'practice/chain.json' ? tampered(data) : null) });
  await reader.open('result', reader.id('library-hours'));
  reader.sees(/Do not rely on this node|could not be verified|FAILED/);
});
function tampered(data) {
  const copy = structuredClone(data);
  for (const [key, value] of Object.entries(copy.state)) if (key.endsWith('/result')) value.winner = value.tally.winner = 0;
  return new Response(JSON.stringify(copy));
}

// -- the screens -----------------------------------------------------------------------------------------------

const CONTROLS = ['INPUT', 'TEXTAREA', 'SELECT'];
/** What holds for every screen in every state. */
function sound(reader, where) {
  const { doc } = reader;
  const text = reader.text;
  assert.ok(text.length > 60, `${where} says something`);
  assert.ok(!/undefined|\bNaN\b|\[object|\bnull\b/.test(text), `${where}: ${/.{30}(undefined|NaN|\[object|null).{30}/.exec(text)?.[0]}`);
  assert.equal(doc.querySelectorAll('h1').length, 1, `${where} has one main heading`);
  let last = 1;
  for (const node of reader.main.all()) {
    const level = /^H([1-6])$/.exec(node.tagName)?.[1];
    if (level) {
      assert.ok(level <= last + 1, `${where}: no level is skipped before "${node.textContent}"`);
      last = Number(level);
    }
  }
  const ids = [...doc.documentElement.all()].map((node) => node.getAttribute('id')).filter(Boolean);
  assert.equal(new Set(ids).size, ids.length, `${where}: ids are unique (${ids.filter((id, i) => ids.indexOf(id) !== i)})`);
  const labels = new Set(doc.querySelectorAll('label').map((node) => node.getAttribute('for')));
  for (const node of reader.main.all()) {
    if (CONTROLS.includes(node.tagName)) assert.ok(labels.has(node.getAttribute('id')) || node.hasAttribute('aria-label'), `${where}: a label for #${node.getAttribute('id')}`);
    if (node.tagName === 'BUTTON') assert.ok(node.getAttribute('type') === 'button' && (node.getAttribute('aria-label') ?? node.textContent).trim().length > 1, `${where}: a name for a button`);
    if (node.hasAttribute('aria-describedby')) assert.ok(ids.includes(node.getAttribute('aria-describedby')), `${where}: ${node.getAttribute('aria-describedby')}`);
    if (node.tagName === 'A') {
      const href = node.getAttribute('href');
      if (!href.startsWith('#')) assert.ok(href === 'plain.html' || href.startsWith('https://github.com/'), `${where}: ${href}`);
      else {
        const { name, id } = parseRoute(href);
        assert.ok(Object.hasOwn(SCREENS, name) && NEEDS_ID.includes(name) === (id !== null), `${where}: ${href} leads somewhere`);
      }
    }
    if (node.tagName === 'TD' || node.tagName === 'TR') assert.ok(!node.hasAttribute('role'), where);
  }
  assert.match(doc.title, /MediVote/);
}
const PLAIN = Object.keys(SCREENS).filter((name) => !NEEDS_ID.includes(name));

test('screens: without a network each one explains itself and offers practice', async () => {
  const reader = await visit();
  assert.match(reader.$('strip').textContent, /Test software\. Not for real elections yet/);
  assert.match(reader.$('foot').textContent, /No election network is connected/);
  for (const name of [...PLAIN, 'nowhere']) {
    await reader.open(name);
    sound(reader, name);
  }
  for (const name of NEEDS_ID) {
    await reader.open(name, 'ab'.repeat(32));
    sound(reader, name);
    reader.sees(/No election network is connected yet/);
  }
  await reader.open('vote'); // no election named
  reader.sees(/This screen does not exist/);
  await reader.open('about');
  reader.sees(/The Median runs this site\. It describes itself as a political party/);
});

test('screens: in practice every one of them works for every election, whatever its state', async () => {
  const reader = await practising();
  assert.match(reader.$('strip').textContent, /Practice\. Made-up voters\. Nothing counts/);
  for (const name of PLAIN) {
    await reader.open(name);
    sound(reader, `practice ${name}`);
  }
  for (const [slug, id] of reader.site.practice.slugs) {
    for (const name of NEEDS_ID) {
      await reader.open(name, id);
      sound(reader, `${name} ${slug}`);
      // No party on a ballot, a receipt or a result.
      if (['vote', 'result', 'register', 'record'].includes(name)) assert.ok(!/The Median|\bparty\b/i.test(reader.text), `${name} ${slug} names no party`);
    }
  }
  await reader.open('election', 'ab'.repeat(32));
  reader.sees(/This could not be loaded/);
  sound(reader, 'an election that is not there');
});

test('screens: the limits are listed, and every counting rule is explained', async () => {
  const reader = await visit({ address: '#safety' });
  for (const [title] of LIMITS) assert.ok(reader.text.includes(title), title);
  await reader.open('how');
  for (const rule of Object.values(RULES)) assert.ok(reader.text.includes(rule.name) && reader.text.includes(rule.line), rule.name);
});

test('how it works: the middle voter machine follows what is pressed', async () => {
  const reader = await visit({ address: '#how' });
  reader.sees(/The middle voter likes C best/);
  for (let i = 0; i < 6; i++) await reader.press('One voter more at A');
  reader.sees(/The middle voter likes A best, and A beats every other choice/);
  await reader.press('Most first choices');
  reader.sees(/6 PM has the most first choices, 9 of 31\. 19 voters would rather have 8 PM\./);
  await reader.press('Instant runoff');
  reader.sees(/10 PM then beats 6 PM, 16 to 15\./);
});

test('voting: rank, change, read back, cast, find, save, and check again', async () => {
  const reader = await practising();
  const id = reader.id('empty-lot');
  await reader.open('vote', id);
  await reader.press("Use a practice voter's key");
  assert.equal(reader.doc.activeElement.textContent, 'Your ranking');
  reader.sees(/Press your first choice/);
  await reader.press('Rank Skate park first');
  assert.equal(reader.doc.activeElement.getAttribute('aria-label'), 'Rank Dog run second', 'the focus goes on to the next choice');
  await reader.press('Rank Playground second');
  await reader.press('Move Playground up');
  assert.match(reader.$('announcer').textContent, /^Your ranking: 1, Playground; 2, Skate park\. 3 choices not ranked\.$/);
  assert.equal(reader.doc.activeElement.getAttribute('aria-label'), 'Move Playground down', 'at the top the focus stays on the row');
  await reader.press('Take Skate park out of the ranking');
  await reader.press('List in random order');
  await reader.press('Rank Dog run second');
  await reader.press('Read my ballot back');
  await reviewed(reader);
  sound(reader, 'the review');
  assert.deepEqual(reader.doc.querySelectorAll('.ballot .choice-name').map((node) => node.textContent), ['Playground', 'Dog run']);
  reader.sees(/A ballot cannot be changed or taken back after it is cast\./);
  await reader.press('Change my ranking');
  assert.equal(reader.buttons('Cast my ballot').length, 0);
  await reader.press('Read my ballot back');
  await reviewed(reader);
  await reader.press('Cast my ballot');
  await reader.until(() => /Your ballot is on the chain/.test(reader.text), 'the ballot on the chain');
  sound(reader, 'the receipt');
  reader.sees(/Keep the receipt to yourself/);
  assert.equal(reader.site.session.hasKey, false, 'the key does not stay');
  await reader.press('Save my receipt');
  assert.equal(reader.saved[0].name, 'medivote-receipt.json');

  await reader.open('check');
  reader.choose('receipt-file', reader.saved[0].bytes);
  await reader.press('Check this file');
  reader.sees(/Your ballot is on the chain/);
  await reader.type('receipt-text', '{"not":"a receipt"}');
  await reader.press('Check this text');
  reader.sees(/This is not a receipt file/);

  // To the end: other voters, the count, the result, and the reader's own count.
  await reader.open('election', id);
  await reader.press('Let pretend voters vote');
  await reader.press('Close voting now');
  reader.sees(/0 of the 2 trustees needed have done their part/);
  await reader.press('Let the trustees open the ballots');
  await reader.open('result', id);
  sound(reader, 'a fresh result');
  await reader.press('Count on this device');
  reader.sees(/Your device counted 19 rankings and got the same head-to-head table/);
  await reader.open('check');
  await reader.press('Look for this ballot');
  await reader.press('Show the ranking on this ballot');
  assert.deepEqual(reader.doc.querySelectorAll('.ballot .choice-name').map((node) => node.textContent), ['Playground', 'Dog run']);
  await reader.press('Forget these receipts');
  reader.sees(/This page has forgotten them/);
  assert.ok(reader.site.receipts.length === 0 && !/Dog run/.test(reader.text));
});

test('voting: an answer that is lost on the way leaves the voter with a receipt and no second vote', async () => {
  const reader = await practising();
  await reader.open('vote', reader.id('empty-lot'));
  await reader.press("Use a practice voter's key");
  await reader.press('Rank Skate park first');
  await reader.press('Read my ballot back');
  await reviewed(reader);
  // The ballot arrives, and the answer does not.
  const { practice, session } = reader.site;
  const honest = session.client.submitTx;
  session.client.submitTx = async (tx) => {
    await honest.call(session.client, tx);
    throw new TypeError('connection lost');
  };
  await reader.press('Cast my ballot');
  reader.sees(/It is not clear whether your ballot arrived/);
  assert.equal(reader.site.receipts.length, 1);
  sound(reader, 'a lost answer');
  session.client.submitTx = honest;
  await reader.press('Look for my ballot');
  await reader.until(() => /Your ballot is on the chain/.test(reader.text), 'the ballot on the chain');
  assert.equal(session.hasKey, false);
  const spares = practice.sparesFor(reader.id('empty-lot'));
  await reader.open('home');
  assert.equal(practice.sparesFor(reader.id('empty-lot')), spares, 'a key that voted is not handed out again');
});

test('voting: a wrong password, a key that is not on the list, and a second ballot are turned away', async () => {
  const reader = await practising();
  const id = reader.id('empty-lot');
  const voter = reader.site.practice.takeVoter(id);
  const bytes = await voter.key.encrypt(PASSWORD, SMALL);
  const open = async (data, password) => {
    reader.choose('vote-key-file', data);
    await reader.type('vote-key-password', password);
    await reader.press('Open my key');
  };
  await reader.open('vote', id);
  await reader.press('Open my key');
  reader.sees(/Choose your key file first/);
  await open(bytes, 'not the password');
  reader.sees(/wrong password or corrupted key file/);
  assert.equal(reader.$('vote-key-password').value, '', 'the password is not left in the box');
  await open(await VoterKey.generate().encrypt(PASSWORD, SMALL), PASSWORD);
  reader.sees(/not on the voter roll of this election.*The list is closed/);
  assert.equal(reader.site.session.hasKey, false);
  const vote = async (choice) => {
    await open(bytes, PASSWORD);
    await reader.press(`Rank ${choice} first`);
    await reader.press('Read my ballot back');
    await reviewed(reader);
    await reader.press('Cast my ballot');
  };
  await vote('Skate park');
  await reader.until(() => /Your ballot is on the chain/.test(reader.text), 'the ballot on the chain');
  await reader.open('vote', id);
  await vote('Dog run');
  reader.sees(/The node did not take your ballot.*A key can vote once/);
});

test('voting: leaving the screen drops the key and gives an unused practice key back', async () => {
  const reader = await practising();
  const id = reader.id('empty-lot');
  const before = reader.site.practice.sparesFor(id);
  await reader.open('vote', id);
  await reader.press("Use a practice voter's key");
  assert.equal(reader.site.session.hasKey, true);
  assert.equal(reader.site.practice.sparesFor(id), before - 1);
  await reader.open('how');
  assert.equal(reader.site.session.hasKey, false);
  assert.equal(reader.site.practice.sparesFor(id), before);
});

test('voting: no ballot is made on a node that does not prove its answers', async () => {
  const reader = await practising();
  const node = reader.site.practice;
  const id = reader.id('empty-lot');
  const honest = node.fetch;
  // The same node, with every proof held back.
  const quiet = async (url, options) => (String(url).includes('/v1/state') ? new Response('{"error":{"code":"not_found","message":"no"}}', { status: 404 }) : honest(url, options));
  const { VotingSession } = await import('../ui/session.mjs');
  const session = new VotingSession({ fetch: quiet });
  session.loadGenesis(node.genesisBytes);
  await session.connect(node.origin);
  reader.site.session = session;
  await reader.open('vote', id);
  reader.sees(/This node does not prove its answers/);
  await reader.press("Use a practice voter's key");
  await reader.press('Rank Skate park first');
  await reader.press('Read my ballot back');
  await reader.until(() => /Your ballot was not made/.test(reader.text), 'the refusal');
  assert.equal(reader.buttons('Cast my ballot').length, 0);
});

test('voting: a browser without cryptography is told so before anything is asked of it', async () => {
  const reader = await practising({ platform: { isSecureContext: false, crypto: { getRandomValues() {} } } });
  await reader.open('vote', reader.id('empty-lot'));
  reader.sees(/This browser cannot vote.*over https/);
  assert.equal(reader.doc.querySelectorAll('input').length, 0);
  await reader.open('keys');
  reader.sees(/This browser cannot make keys/);
});

test('organizing: an election from the first word to an open vote', async () => {
  const reader = await practising();
  await reader.open('organize-new');
  await reader.press('Read it back');
  reader.sees(/Write the question first/);
  await reader.press('Fill in an example');
  await reader.type('new-threshold', '1');
  await reader.press('Read it back');
  reader.sees(/One trustee alone can read every ballot/);
  await reader.type('new-threshold', '4');
  await reader.press('Read it back');
  reader.sees(/threshold must be between 1 and the number of trustees/);
  await reader.type('new-threshold', '2');
  // The form keeps what was typed while another screen is looked at.
  await reader.open('keys');
  await reader.open('organize-new');
  assert.equal(reader.$('new-title').value, 'Where should the new bench go?');
  await reader.press('Read it back');
  sound(reader, 'the definition');
  await reader.press('Save the definition');
  const definition = JSON.parse(new TextDecoder().decode(reader.saved[0].bytes));
  assert.deepEqual([reader.saved[0].name, definition.candidates.length, definition.threshold, definition.chain_id], ['election.json', 3, 2, 'practice']);
  await reader.press('Put it on the practice chain');
  await reader.until(() => reader.address.startsWith('#manage-'), 'the organizer tools');
  await reader.settled();
  const id = reader.address.slice(-64);

  // A voter with a key of their own.
  await reader.open('register', id);
  await reader.type('register-new-password', 'short');
  await reader.type('register-new-again', 'short');
  await reader.press('Make my key and save it');
  reader.sees(/at least 10 characters/);
  await reader.type('register-new-password', PASSWORD);
  await reader.type('register-new-again', `${PASSWORD}!`);
  await reader.press('Make my key and save it');
  reader.sees(/not the same/);
  assert.equal(reader.site.session.hasKey, false, 'no key without a file');
  await reader.type('register-new-again', PASSWORD);
  await reader.press('Make my key and save it');
  sound(reader, 'a new key');
  await reader.press('Hand it to the practice registrar');
  reader.sees(/Your key is on the practice list/);

  await reader.open('manage', id);
  await reader.press('Make 12 pretend voters');
  await reader.press('Check the lines');
  await reader.press('Add 12 voters');
  reader.sees(/The list had 1 and now has 13\./);
  await reader.press('Close the voter list');
  reader.sees(/Fill in how many voters/);
  await reader.type('seal-count', '14');
  await reader.press('Close the voter list');
  reader.sees(/has 13 voters, not 14\. Nothing was closed/);
  await reader.type('seal-count', '13');
  await reader.press('Close the voter list');
  reader.sees(/Closed, with 13 voters/);
  await reader.press('Let the trustees finish the key');
  await reader.press('Let the trustees sort the voters');
  await reader.press('Skip to the opening time');
  sound(reader, 'the organizer tools of an open election');
  await reader.open('vote', id);
  reader.sees(/Your key/);
});

test('organizing: only totals can be opened when the rule and the ballots allow it', async () => {
  const reader = await visit();
  // Outside practice, with a chain to write for: the practice chain, looked at as a live one.
  const node = await PracticeNode.create(JSON.parse(file('practice', 'chain.json')));
  const { fetch } = reader.environment;
  reader.environment.fetch = (url, options) => (String(url).startsWith(node.origin) ? node.fetch(url, options) : fetch(url, options));
  await reader.site.connectLive(node.genesisBytes, node.origin, { name: 'A live one' });
  await reader.settled();
  assert.match(reader.$('foot').textContent, /Connected to A live one/);
  await reader.open('organize-new');
  const rules = () => reader.$('new-rule').children.map((option) => option.getAttribute('value') ?? option.own.value);
  assert.equal(rules().length, 7);
  assert.equal(reader.$('new-rule').value, 'condorcet_irv');
  await reader.$('new-mode-pairwise').click();
  assert.ok(rules().length === 5 && !rules().includes('irv') && !rules().includes('condorcet_irv'));
  assert.ok(reader.$('new-partial').disabled && !reader.$('new-partial').checked);
  await reader.open('manage', [...node.slugs.values()].find((id) => node.statusOf(id) === 'setup'));
  reader.sees(/Only the registrar named in this election can add voters/);
  sound(reader, 'a live election without a key');
});

test('keys: a trustee gets two files and one line to send', async () => {
  const website = await visit({ address: '#keys' });
  await website.$('key-kind-trustee').click();
  website.sees(/So this website makes none/);
  assert.equal(website.doc.getElementById('key-password'), null);
  sound(website, 'trustee keys on a website');
  const reader = await visit({ address: '#keys', origin: 'http://localhost:26657' });
  await reader.$('key-kind-trustee').click();
  await reader.type('key-password', PASSWORD);
  await reader.type('key-again', PASSWORD);
  await reader.press('Make the key');
  reader.sees(/Fill in the name first/);
  await reader.type('key-name', 'Ada');
  await reader.press('Make the key');
  assert.deepEqual(reader.saved.map((item) => item.name), ['trustee-sign.json', 'trustee-transport.json']);
  const line = reader.doc.querySelector('.copy-block code').textContent;
  assert.equal(parseTrustees(line)[0].name, 'Ada');
  sound(reader, 'keys');
  reader.choose('key-look-file', reader.saved[0].bytes);
  await reader.press('Show what it says');
  reader.sees(/a trustee's signing key/);
  assert.ok(reader.text.includes(toHex(parseTrustees(line)[0].signKey)));
});

test('files that a browser does not save are shown as text', async () => {
  const reader = await visit({ address: '#keys', download: async () => false });
  await reader.type('key-password', PASSWORD);
  await reader.type('key-again', PASSWORD);
  await reader.press('Make the key');
  reader.sees(/This browser did not save medivote-key\.json/);
  const shown = reader.doc.querySelectorAll('textarea').find((node) => node.getAttribute('id').startsWith('text-of-'));
  assert.equal((await VoterKey.decrypt(new TextEncoder().encode(shown.value), PASSWORD)).publicHex.length, 66);
});

test('the network: a wrong fingerprint or a silent node is said, and practice still works', async () => {
  const node = await PracticeNode.create(JSON.parse(file('practice', 'chain.json')));
  const config = (hash) => ({ operator: { name: 'A club' }, network: { name: 'Club', genesis: 'genesis.json', genesis_hash: hash, node: node.origin } });
  const serve = (hash, up = true) => (url, options) => {
    if (url === 'site.json') return new Response(JSON.stringify(config(hash)));
    if (url === 'genesis.json') return new Response(node.genesisBytes);
    return url.startsWith(node.origin) && up ? node.fetch(url, options) : null;
  };
  const wrong = await visit({ address: '#elections', answer: serve('ab'.repeat(32)) });
  wrong.sees(/could not connect to its election network.*does not have the fingerprint.*Do not vote here/);
  const right = (await practising()).site.network.fingerprint;
  const down = await visit({ address: '#elections', answer: serve(right, false) });
  down.sees(/could not connect to its election network/);
  await down.press('Start practice');
  down.sees(/Practice elections/);
  const good = await visit({ address: '#elections', answer: serve(right) });
  good.sees(/What should go on the empty lot/);
  assert.equal(good.site.isPractice, false);
  // Then it goes quiet while an election is watched.
  let up = true;
  const watched = await visit({ answer: (url, options) => serve(right, up)(url, options) });
  await watched.open('election', node.slugs.get('empty-lot'));
  up = false;
  await watched.until(() => /The node is not answering/.test(watched.$('strip').textContent), 'the notice');
  up = true;
  await watched.until(() => /Test software/.test(watched.$('strip').textContent), 'the notice to go');
});

test('the device test tries what a voter needs', async () => {
  const reader = await visit({ address: '#device' });
  await reader.press('Start the test');
  await reader.until(() => /This device can vote/.test(reader.text), 'the end of the test');
  reader.sees(/Works Sealing a ballot in a group of 32: \d/);
});

test('the menu opens, closes with Escape, and marks where the reader is', async () => {
  const reader = await visit();
  const button = reader.$('menu-button');
  await button.click();
  assert.equal(button.getAttribute('aria-expanded'), 'true');
  for (const listener of reader.doc.listeners.get('keydown')) listener({ key: 'Escape' });
  assert.equal(button.getAttribute('aria-expanded'), 'false');
  assert.equal(reader.doc.activeElement, button);
  await reader.open('organize-new');
  assert.deepEqual(reader.$('menu').querySelectorAll('a').filter((node) => node.hasAttribute('aria-current')).map((node) => node.textContent), ['Organize']);
});

// -- the trustees ------------------------------------------------------------------------------------------

/** A new election on the practice chain with these trustees, made without the form.  Resolves to its id. */
async function practiceElection(reader, { trustees = null, threshold = 2 } = {}) {
  const { site } = reader;
  const { practice } = site;
  const bytes = (hex) => fromHex(hex);
  const config = new ElectionConfig({
    chainId: site.network.chainId, title: 'Which tree for the yard?', candidates: ['Oak', 'Maple', 'Birch'], ballotMode: 'encrypted_ranking', tallyRule: 'condorcet_irv', allowTruncation: true,
    opensAtMs: practice.timeMs + 86400000, closesAtMs: practice.timeMs + 2 * 86400000, registrar: bytes(practice.registrar.publicHex),
    trustees: trustees ?? practice.trustees.map((item) => new TrusteeInfo(item.name, bytes(item.sign_key), Point.fromHex(item.transport_key))),
    threshold, ringSize: 4, nonce: new Uint8Array(16).fill(threshold),
  });
  await site.sendAndWait(await electionCreateTx(config, practice.admin));
  return toHex(config.electionId);
}
async function closedList(reader, id) {
  await reader.open('manage', id);
  await reader.press('Make 12 pretend voters');
  await reader.press('Check the lines');
  await reader.press('Add 12 voters');
  await reader.type('seal-count', '12');
  await reader.press('Close the voter list');
}
const stepsDone = (reader) => reader.doc.querySelectorAll('.phase-done').map((node) => node.querySelector('h3').textContent.replace(/Done.*$/, ''));

test('trustee: one missing step of a recorded key, done with the real checks', async () => {
  const reader = await practising();
  const id = reader.id('mural-theme');
  await reader.open('manage', id);
  await reader.main.querySelectorAll('a').find((link) => link.textContent === 'Be a trustee') ?? assert.fail('no way to the trustee tools');
  await reader.open('trustee', id);
  sound(reader, 'the trustee tools');
  await reader.press('Be Practice trustee 3');
  reader.sees(/Check the pieces you got/);
  sound(reader, 'a step of a trustee');
  await reader.press('Check them and prove my share');
  reader.sees(/The registrar still has to close the voter list/);
  assert.equal(stepsDone(reader).length, 4);
  // Another chair of the same election has nothing left to do in the key either.
  await reader.press('Stop being this trustee');
  await reader.press('Be Practice trustee 1');
  reader.sees(/The registrar still has to close the voter list/);
});

test('trustee: the part that was missing opens the ballots and the count follows', async () => {
  const reader = await practising();
  const id = reader.id('market-day');
  await reader.open('trustee', id);
  await reader.press('Be Practice trustee 1');
  reader.sees(/Voting is over\. This opens your part of the 12 ballots\. They open only together with 1 other trustee\./);
  await reader.press('Open my part of the ballots');
  reader.sees(/This election is counted\. Your work is done\./);
  sound(reader, 'a trustee whose work is done');
  await reader.open('result', id);
  await reader.press('Count on this device');
  reader.sees(/Same result|got the same head-to-head table/);
  await reader.open('trustee', id);
  assert.equal(reader.buttons(/^Be /).length, 0);
});

test('trustee: every step from the election file to the count, and the file is needed', async () => {
  const reader = await practising();
  const id = await practiceElection(reader);
  await reader.open('trustee', id);
  await reader.press('Be Practice trustee 2');
  reader.sees(/It cannot be made again/);
  await reader.type('trustee-new-password', PASSWORD);
  await reader.type('trustee-new-again', PASSWORD);
  await reader.press('Make and save the file');
  const first = reader.saved.at(-1);
  assert.equal(first.name, 'trustee-election.json');
  sound(reader, 'a new election file');
  // A second one replaces the first; the first is then not the copy that counts.
  await reader.type('trustee-new-password', PASSWORD);
  await reader.type('trustee-new-again', PASSWORD);
  await reader.press('Make and save the file');
  const saved = reader.saved.at(-1).bytes;
  reader.choose('trustee-saved-file', first.bytes);
  await reader.type('trustee-saved-password', PASSWORD);
  await reader.press('Check my copy');
  reader.sees(/not the one that was just made/);
  const height = reader.site.practice.height;
  reader.choose('trustee-saved-file', saved);
  await reader.type('trustee-saved-password', PASSWORD);
  await reader.press('Check my copy');
  assert.equal(reader.site.practice.height, height, 'nothing is published before the file was read back');

  await reader.press('Lock in my part');
  await reader.press('Publish the public half');
  await reader.press('Send the pieces');
  await reader.press('Check them and prove my share');
  reader.sees(/The registrar still has to close the voter list/);
  await closedList(reader, id);
  // Away and back: the practice chair remembers what the trustee keeps.
  await reader.open('trustee', id);
  await reader.press('Be Practice trustee 2');
  await reader.press('Add my part');
  reader.sees(/You are needed again when voting is over/);
  assert.deepEqual(stepsDone(reader).length, 5);
  await reader.press('Skip to the opening time');
  await reader.press('Let pretend voters vote');
  await reader.press('Close voting now');
  assert.equal(reader.buttons('Let the trustees open the ballots').length, 1);
  await reader.press('Open my part of the ballots');
  reader.sees(/This election is counted/);
  await reader.open('record', id);
  sound(reader, 'the record of an election with a trustee');
  assert.ok(!reader.text.includes(PASSWORD));
});

test('trustee: with keys of their own the reader is waited for, and a lost or foreign file stops them', async () => {
  const reader = await practising();
  const { practice } = reader.site;
  const sign = await RoleKey.generate('trustee-sign');
  const transport = await makeTransportKey(PASSWORD, SMALL);
  const others = practice.trustees.slice(0, 2).map((item) => new TrusteeInfo(item.name, fromHex(item.sign_key), Point.fromHex(item.transport_key)));
  const trustees = [...others, new TrusteeInfo('Me', fromHex(sign.publicHex), Point.fromHex(transport.publicHex))];
  const id = await practiceElection(reader, { trustees, threshold: 3 });
  const signFile = await sign.encrypt(PASSWORD, SMALL);
  const enter = async () => {
    await reader.open('trustee', id);
    assert.equal(reader.buttons(/^Be /).length, 2);
    reader.choose('trustee-sign-file', signFile);
    reader.choose('trustee-transport-file', transport.file);
    await reader.type('trustee-password', PASSWORD);
    await reader.press('Open my keys');
  };
  await reader.open('trustee', id);
  reader.choose('trustee-sign-file', transport.file);
  reader.choose('trustee-transport-file', signFile);
  await reader.type('trustee-password', PASSWORD);
  await reader.press('Open my keys');
  reader.sees(/needs one of the kind "trustee-sign"/);
  await enter();
  reader.sees(/The keys of Me|You are Me/);
  await reader.type('trustee-new-password', PASSWORD);
  await reader.type('trustee-new-again', PASSWORD);
  await reader.press('Make and save the file');
  const saved = reader.saved.at(-1).bytes;
  await reader.press('Go on without checking it');
  await reader.press('Lock in my part');
  // The pretend trustees cannot finish without the reader.
  await reader.open('manage', id);
  reader.sees(/0 of 3 trustees have finished/);
  assert.equal(practice.trusteesCan(id), null);
  await enter();
  reader.sees(/Open your election file/);
  assert.equal(reader.buttons('Make and save the file').length, 0, 'a second file is never offered');
  reader.choose('trustee-state-file', signFile);
  await reader.type('trustee-state-password', PASSWORD);
  await reader.press('Open my election file');
  reader.sees(/needs the trustee's election file/);
  reader.choose('trustee-state-file', saved);
  await reader.type('trustee-state-password', PASSWORD);
  await reader.press('Open my election file');
  for (const label of ['Publish the public half', 'Send the pieces', 'Check them and prove my share']) await reader.press(label);
  reader.sees(/The registrar still has to close the voter list/);
  // In another election these keys are nobody's.
  await reader.open('trustee', reader.id('mural-theme'));
  reader.choose('trustee-sign-file', signFile);
  reader.choose('trustee-transport-file', transport.file);
  await reader.type('trustee-password', PASSWORD);
  await reader.press('Open my keys');
  reader.sees(/does not belong to a trustee of this election/);
});

test('trustee: a website takes no trustee key, the own computer does, and a node cannot trick one', async () => {
  const node = await PracticeNode.create(JSON.parse(file('practice', 'chain.json')));
  const id = node.slugs.get('market-day');
  let lie = null;
  const posted = [];
  const answer = async (url, options) => {
    if (!url.startsWith(node.origin)) return null;
    if (options?.method === 'POST') posted.push(url);
    const real = await node.fetch(url, options);
    const changed = lie?.(decodeURIComponent(url), JSON.parse(await real.text()));
    return changed ? { ok: true, status: 200, text: async () => JSON.stringify(changed) } : real;
  };
  const live = async (origin) => {
    const reader = await visit({ origin, answer });
    await reader.site.connectLive(node.genesisBytes, node.origin, { name: 'A live one' });
    await reader.open('trustee', id);
    return reader;
  };
  const website = await live('https://themedian.example');
  website.sees(/This website does not take a trustee’s key/);
  sound(website, 'the trustee tools on a website');
  assert.equal(website.doc.querySelectorAll('input').length, 0);
  assert.equal(trusteeDoor({ isPractice: false, env: { origin: 'http://127.0.0.1.example.org' } }), null);
  assert.equal(trusteeDoor({ isPractice: false, env: { origin: 'http://[::1]:26657' } }), 'own');

  const own = await live('http://127.0.0.1:26657');
  own.sees(/This page was loaded from this computer/);
  assert.ok(own.doc.getElementById('trustee-sign-file') && own.doc.getElementById('trustee-transport-file'));
  sound(own, 'the trustee tools on the own computer');

  // The same work without the screen, against a node that lies.
  const { signKey, transportSecret, kept } = node.takeChair(id, 1);
  const client = own.site.client;
  const work = await new TrusteeWork({ client, idHex: id, chainId: 'practice', workLimit: 2000, signKey, transportSecret, send: async (tx) => (await client.submitTx(tx), node.height) }).open();
  work.useSession(kept);
  assert.equal((await work.next()).step, 'open');
  const change = (part, make) => (url, body) => (url.includes(part) ? make(body) : null);
  const ballot = node.slugs.get('empty-lot');
  const { value: other } = JSON.parse(await (await node.fetch(`${node.origin}/v1/state?key=election/${ballot}/bases/000000`)).text());
  const lies = [
    [change('/bases/000000', (body) => ({ ...body, proof: { ...body.proof, value: toHex(canonicalBytes(other)) } })), /could not be proved/], // ballots of an open election
    [change('/bases/000000', (body) => ({ ...body, proof: null, value: null })), /list of what to open is incomplete/],
    [change('/bases/000000', (body) => ({ ...body, height: 5 })), /could not be proved|old state/],
    [change('/meta', (body) => ({ ...body, proof: { ...body.proof, value: body.proof.value.replace(toHex(new TextEncoder().encode('"closed"')), toHex(new TextEncoder().encode('"sealed"'))) } })), /could not be proved/],
  ];
  for (const [make, says] of lies) {
    lie = make;
    await assert.rejects(work.act('open'), says);
  }
  assert.equal(posted.length, 0, 'nothing was sent while the node lied');
  lie = null;
  assert.equal((await work.act('open')).step, 'over');
  assert.equal(posted.length, 1);
  assert.ok(!JSON.stringify(work).includes(toHex(kept).slice(82, 146)));
});
