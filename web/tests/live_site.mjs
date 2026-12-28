// The website against a real node: run by tests/integration/test_site_against_node.py.
//
//     node web/tests/live_site.mjs job.json out.json
//
// The page and its settings are the ones THE NODE SERVES; the site's own
// entry point (`startSite` of web/site.mjs) runs on the document of
// page_dom.mjs, and a reader presses the site's buttons.  Requests go over
// real HTTP.  Each job is a list of steps; what each step saw goes to out.json.

import assert from 'node:assert/strict';
import { readFileSync, writeFileSync } from 'node:fs';
import { startSite } from '../site.mjs';
import { PageDocument, Reader } from './page_dom.mjs';

const [, , jobPath, outPath] = process.argv;
const job = JSON.parse(readFileSync(jobPath, 'utf8'));
const out = { steps: [], failure: null, asked: [] };
const text = (bytes) => new TextDecoder().decode(bytes);
const bytes = (value) => new TextEncoder().encode(value);

/** A fresh visit: a new document, a new site, nothing left from the last one. */
async function visit() {
  const answer = await fetch(`${job.url}/`);
  assert.equal(answer.status, 200);
  const doc = new PageDocument(await answer.text());
  const reader = new Reader(doc, {
    origin: job.url,
    fetch: (address, options) => {
      const url = new URL(address, `${job.url}/`);
      out.asked.push(`${options?.method ?? 'GET'} ${url.origin === job.url ? '' : url.origin}${url.pathname}`);
      return fetch(url, options);
    },
  });
  reader.site = await startSite(doc, reader.environment);
  await reader.settled();
  return reader;
}

const PASSWORD = 'a password for this test';

const steps = {
  /** What a first-time visitor sees, and which network the site connected to by itself. */
  async look({ screens }) {
    const reader = await visit();
    const seen = {};
    for (const [name, id] of screens) {
      await reader.open(name, id ?? null);
      seen[name] = reader.text;
    }
    return { seen, strip: reader.$('strip').textContent, foot: reader.$('foot').textContent, network: reader.site.network?.name ?? null };
  },

  /** An organizer writes an election and signs it with the administrator's key file. */
  async create({ form, admin_key }) {
    const reader = await visit();
    await reader.open('organize-new');
    await reader.type('new-title', form.title);
    const inputs = () => reader.doc.querySelectorAll('.choice-inputs input');
    while (inputs().length < form.choices.length) await reader.press('Add a choice');
    form.choices.forEach((name, i) => (inputs()[i].value = name));
    await reader.type('new-rule', form.rule);
    await reader.type('new-opens', form.opens);
    await reader.type('new-closes', form.closes);
    await reader.type('new-registrar', form.registrar);
    await reader.type('new-trustees', form.trustees.map((trustee) => JSON.stringify(trustee)).join('\n'));
    await reader.type('new-threshold', String(form.threshold));
    await reader.type('new-group', String(form.group));
    await reader.press('Read it back');
    const review = reader.text;
    // The registrar's key is not an administrator's: refused before anything is sent.
    const before = out.asked.length;
    reader.choose('new-admin-file', bytes(admin_key.wrong));
    await reader.type('new-admin-password', admin_key.password);
    await reader.press('Sign and create the election');
    reader.sees(/this step needs one of the kind "admin"/);
    assert.ok(!out.asked.slice(before).some((line) => line.startsWith('POST')));
    reader.choose('new-admin-file', bytes(admin_key.file));
    await reader.type('new-admin-password', admin_key.password);
    await reader.press('Sign and create the election');
    await reader.until(() => reader.address.startsWith('#manage-'), 'the organizer tools');
    await reader.settled();
    return { review, election: reader.address.slice(-64), manage: reader.text, password_left: reader.doc.getElementById('new-admin-password')?.value ?? '' };
  },

  /** A voter makes a key on the registration screen and copies the line for the registrar. */
  async register({ election }) {
    const reader = await visit();
    await reader.open('register', election);
    await reader.type('register-new-password', PASSWORD);
    await reader.type('register-new-again', PASSWORD);
    await reader.press('Make my key and save it');
    await reader.press('Copy');
    return { line: reader.copied, key_file: text(reader.saved[0].bytes), name: reader.saved[0].name };
  },

  /** The registrar adds the voters and closes the list. */
  async roll({ election, registrar_key, stranger_key, lines }) {
    const reader = await visit();
    await reader.open('manage', election);
    reader.choose('registrar-file', bytes(stranger_key.file));
    await reader.type('registrar-password', stranger_key.password);
    await reader.press('Open the registrar’s key');
    reader.sees(/not the one named in this election/);
    reader.choose('registrar-file', bytes(registrar_key.file));
    await reader.type('registrar-password', registrar_key.password);
    await reader.press('Open the registrar’s key');
    await reader.type('roll-lines', ['not a line', ...lines, lines[0]].join('\n'));
    await reader.press('Check the lines');
    const checked = reader.text;
    await reader.press(`Add ${lines.length} voters`);
    await reader.until(() => /voters added/.test(reader.text), 'the voters to be added');
    const added = reader.text;
    await reader.type('seal-count', String(lines.length + 1));
    await reader.press('Close the voter list');
    reader.sees(/Nothing was closed/);
    await reader.type('seal-count', String(lines.length));
    await reader.press('Close the voter list');
    await reader.until(() => /Nobody can be added or removed/.test(reader.text), 'the list to be closed');
    return { checked, added, closed: reader.text };
  },

  /** A trustee opens their keys on the page their own computer serves, and presses the buttons named in `presses`. */
  async trustee({ election, keys, state, presses }) {
    const reader = await visit();
    await reader.open('trustee', election);
    reader.sees(/This page was loaded from this computer/);
    reader.choose('trustee-sign-file', bytes(keys.sign));
    reader.choose('trustee-transport-file', bytes(keys.transport));
    await reader.type('trustee-password', keys.password);
    await reader.press('Open my keys');
    let made = null;
    if (state === null) {
      await reader.type('trustee-new-password', PASSWORD);
      await reader.type('trustee-new-again', PASSWORD);
      await reader.press('Make and save the file');
      made = text(reader.saved[0].bytes);
      assert.ok(!out.asked.some((line) => line.startsWith('POST')));
      reader.choose('trustee-saved-file', bytes(made));
      await reader.type('trustee-saved-password', PASSWORD);
      await reader.press('Check my copy');
    } else {
      reader.choose('trustee-state-file', bytes(state));
      await reader.type('trustee-state-password', 'not the password');
      await reader.press('Open my election file');
      reader.sees(/wrong password/);
      await reader.type('trustee-state-password', PASSWORD);
      await reader.press('Open my election file');
    }
    const seen = [];
    for (const label of presses) {
      await reader.press(label);
      seen.push(reader.text);
    }
    return { state: made ?? state, seen, passwords_left: reader.doc.querySelectorAll('input').map((input) => input.value).filter(Boolean) };
  },

  async vote({ election, key_file, ranking, choices }) {
    const reader = await visit();
    await reader.open('vote', election);
    if (!reader.doc.getElementById('vote-key-file')) return { turned_away: reader.text };
    reader.choose('vote-key-file', bytes(key_file));
    await reader.type('vote-key-password', 'not the password');
    await reader.press('Open my key');
    reader.sees(/wrong password/);
    await reader.type('vote-key-password', PASSWORD);
    await reader.press('Open my key');
    for (const choice of ranking) await reader.press(new RegExp(`^Rank ${choices[choice]} (first|second|third|fourth)$`));
    await reader.press('Read my ballot back');
    const review = reader.text;
    await reader.press('Cast my ballot');
    await reader.until(() => /Your ballot is on the chain|did not take your ballot/.test(reader.text), 'the ballot on the chain');
    const after = reader.text;
    if (/did not take/.test(after)) return { review, refused: after };
    await reader.press('Save my receipt');
    const receipt = text(reader.saved.at(-1).bytes);
    // The key does not stay: going back to the voting screen asks for it again.
    assert.equal(reader.site.session.hasKey, false);
    return { review, after, receipt: JSON.parse(receipt), receipt_file: receipt };
  },

  async check({ receipt_file, opened }) {
    const reader = await visit();
    await reader.open('check');
    await reader.type('receipt-text', receipt_file);
    await reader.press('Check this text');
    const report = reader.text;
    if (opened) await reader.press('Show the ranking on this ballot');
    return { report, opened: opened ? reader.doc.querySelectorAll('.ballot .choice-name').map((node) => node.textContent) : null };
  },

  async result({ election }) {
    const reader = await visit();
    await reader.open('result', election);
    const before = reader.text;
    await reader.press('Count on this device');
    return { before, winner: reader.doc.querySelector('.winner-name').textContent, counted: reader.text };
  },
};

try {
  for (const step of job.steps) out.steps.push({ kind: step.kind, ...(await steps[step.kind](step)) });
} catch (error) {
  out.failure = String(error?.stack ?? error);
}
writeFileSync(outPath, JSON.stringify(out));
process.exit(out.failure === null ? 0 : 1);
