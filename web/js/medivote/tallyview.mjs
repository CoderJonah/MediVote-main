// Show an explained tally result: the twin of medivote/tally/report.py
// (`render_view` and `render_text`).
//
// `tallyView(obj)` takes the object Python's `Explanation.to_obj()` produces
// (parsed from JSON) and returns
//
//   { title, sections: [{ id, heading, paragraphs, table, notes }], text }
//
// where `table` is null or `{ columns: [...], rows: [[...], ...] }` of
// strings, and `text` is the whole explanation as plain text, character for
// character what Python's `to_text()` returns.  `tallyText(obj)` is just the
// text.  There is no DOM code here: a page turns the structure into elements
// itself, and must insert every string as text, never as HTML.
//
// The sections, by `id`: result, agreement (one paragraph: are the
// head-to-head winner and the instant-runoff winner the same candidate),
// pairwise, irv, scores, rules, median, ties.  The numbers behind them are in
// `obj.facts` (for example `facts.agreement.status`, `facts.irv.rounds`,
// `facts.irv.transfers`, `facts.pairwise`) for a page that wants to draw
// something of its own.
//
// What is done on which side.  The wording (headings, paragraphs, notes) is
// written once, in Python, and travels in the object; this module checks and
// lays it out.  The tables are not in the object: they are rebuilt here from
// `obj.facts` (the pairwise matrix, the instant-runoff rounds, the scores,
// the comparison of rules, the first choices along the axis), exactly as
// report.py rebuilds them, and web/tests/tallyview.test.mjs checks both
// against vectors that tests/unit/test_tally_report.py generates and
// keeps current.
//
// Checking is strict about the envelope (exact keys, types, lengths, no
// control characters or line breaks in any string) and reads `facts` only as
// far as the tables need.  Differences from Python that are known and
// accepted: Python also runs its full pairwise-matrix consistency check
// (`validate_pairwise`, including the triangle condition), which is not
// ported; and "printable" is decided by each language's own Unicode tables,
// which can differ for code points assigned in one version and not the other.

import { MediVoteError } from './errors.mjs';

/** The object is not a well-formed explanation. */
export class TallyViewError extends MediVoteError {}

export const FORMAT_VERSION = 1;
// The same as MAX_NAME_CHARS in election.mjs: any candidate name a definition may hold can be shown.
export const MAX_NAME_LENGTH = 100;
export const MAX_TEXT_LENGTH = 8192;
export const MAX_SECTIONS = 16;
export const MAX_LINES = 256;
export const MIN_CANDIDATES = 2;
export const MAX_CANDIDATES = 64;
export const MAX_BALLOTS = 2 ** 40;
export const RULES = Object.freeze([
  'condorcet_irv', 'irv', 'ranked_pairs', 'schulze', 'minimax', 'copeland', 'borda',
]);

// Python's str.isprintable(): no "Other" and no "Separator" characters except the plain space.
const UNPRINTABLE = /(?! )[\p{C}\p{Z}]/u;

function fail(message) {
  throw new TallyViewError(message);
}

function isObject(value) {
  if (value === null || typeof value !== 'object' || Array.isArray(value)) return false;
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

function hasExactKeys(value, keys) {
  const own = Object.keys(value);
  return own.length === keys.length && keys.every((key) => Object.hasOwn(value, key));
}

/** Length in code points, which is what Python's len() counts. */
function width(text) {
  let count = 0;
  for (const _ of text) count += 1; // eslint-disable-line no-unused-vars
  return count;
}

function checkText(value, what, limit = MAX_TEXT_LENGTH) {
  if (typeof value !== 'string' || !value.isWellFormed()) fail(`${what} must be a string`);
  const size = width(value);
  if (size < 1 || size > limit) fail(`${what} must be a string of 1 to ${limit} characters`);
  if (UNPRINTABLE.test(value) || value !== value.trim()) {
    fail(`${what} must be printable text without line breaks or surrounding spaces`);
  }
  return value;
}

function checkLines(value, what) {
  if (!Array.isArray(value) || value.length > MAX_LINES) fail(`${what} must be a list of at most ${MAX_LINES} strings`);
  return value.map((line) => checkText(line, what));
}

function number(value) {
  if (typeof value !== 'number' || !Number.isSafeInteger(value)) {
    fail('the explanation holds a number that is not a safe integer');
  }
  return String(value);
}

function candidateOf(value, n) {
  if (typeof value !== 'number' || !Number.isSafeInteger(value) || value < 0 || value >= n) {
    fail('the explanation names a candidate that does not exist');
  }
  return value;
}

function matrixOf(facts, n) {
  const m = facts.pairwise;
  if (!Array.isArray(m) || m.length !== n) fail('a pairwise matrix needs one row per candidate');
  for (const row of m) {
    if (!Array.isArray(row) || row.length !== n) fail('a pairwise matrix needs one column per candidate');
    for (const value of row) {
      if (typeof value !== 'number' || !Number.isSafeInteger(value) || value < 0 || value > MAX_BALLOTS) {
        fail('a pairwise count is out of range');
      }
    }
  }
  for (let i = 0; i < n; i += 1) {
    if (m[i][i] !== 0) fail('the diagonal of a pairwise matrix must be zero');
    for (let j = i + 1; j < n; j += 1) {
      if (m[i][j] + m[j][i] > MAX_BALLOTS) fail('a pair has more preferences than there are ballots');
    }
  }
  return m;
}

function tablePairwise(facts, names) {
  const n = names.length;
  const m = matrixOf(facts, n);
  const rows = [];
  for (let i = 0; i < n; i += 1) {
    for (let j = i + 1; j < n; j += 1) {
      let outcome = 'tie';
      if (m[i][j] > m[j][i]) outcome = `${names[i]} wins by ${m[i][j] - m[j][i]}`;
      else if (m[i][j] < m[j][i]) outcome = `${names[j]} wins by ${m[j][i] - m[i][j]}`;
      rows.push([`${names[i]} v ${names[j]}`, `${m[i][j]} - ${m[j][i]}`, outcome]);
    }
  }
  return { columns: ['Contest', 'Votes', 'Result'], rows };
}

function tableIrv(facts, names) {
  const n = names.length;
  const record = facts.irv;
  if (!isObject(record) || !Array.isArray(record.rounds)) fail('the explanation has no instant-runoff count');
  if (record.rounds.length < 1 || record.rounds.length > n) {
    fail("the explanation's instant-runoff count has too many rounds");
  }
  const rows = [];
  for (const entry of record.rounds) {
    if (!isObject(entry)) fail('malformed instant-runoff round');
    const counts = entry.counts;
    if (!Array.isArray(counts) || counts.length !== n) fail('malformed instant-runoff round');
    const cells = [number(entry.round)];
    for (const value of counts) cells.push(value === null ? '-' : number(value));
    cells.push(number(entry.exhausted), number(entry.threshold));
    const out = entry.eliminated;
    cells.push(out === null || out === undefined ? '-' : names[candidateOf(out, n)]);
    rows.push(cells);
  }
  return { columns: ['Round', ...names, 'Exhausted', 'Needed to win', 'Eliminated'], rows };
}

function tableScores(facts, names) {
  const scores = facts.scores;
  if (!Array.isArray(scores) || scores.length !== names.length) fail('the explanation has no scores');
  return { columns: ['Candidate', 'Score'], rows: names.map((name, c) => [name, number(scores[c])]) };
}

function tableRules(facts, names, labels) {
  const comparison = facts.comparison;
  if (!isObject(comparison) || !Array.isArray(comparison.groups)) fail('the explanation has no comparison of rules');
  if (comparison.groups.length > RULES.length) fail("the explanation's comparison has too many groups");
  const rows = [];
  for (const group of comparison.groups) {
    if (!isObject(group) || !Array.isArray(group.rules) || group.rules.length > RULES.length) {
      fail('malformed group of rules');
    }
    const shown = group.rules.map((rule) => {
      if (typeof rule !== 'string' || !Object.hasOwn(labels, rule)) fail('the explanation names an unknown rule');
      return labels[rule] + (rule === facts.rule ? ' (used)' : '');
    });
    const winner = group.winner;
    rows.push([
      winner === null || winner === undefined ? 'nobody' : names[candidateOf(winner, names.length)],
      shown.join('; '),
    ]);
  }
  return { columns: ['Elects', 'Counting rules'], rows };
}

function tablePeaks(facts, names) {
  const n = names.length;
  const report = facts.single_peaked;
  if (!isObject(report)) fail('the explanation has no single-peaked report');
  const axis = report.axis;
  const counts = report.peak_counts;
  if (!Array.isArray(axis) || !Array.isArray(counts) || axis.length !== n || counts.length !== n) {
    fail('malformed single-peaked report');
  }
  const rows = axis.map((candidate, place) => [
    number(place + 1), names[candidateOf(candidate, n)], number(counts[place]),
  ]);
  return { columns: ['Place on the line', 'Candidate', 'First choices'], rows };
}

const TABLE_BUILDERS = new Map([
  ['pairwise', tablePairwise],
  ['irv', tableIrv],
  ['scores', tableScores],
  ['rules', tableRules],
  ['peaks', tablePeaks],
]);

export const TABLES = Object.freeze([...TABLE_BUILDERS.keys()]);

function pad(cell, size) {
  return cell + ' '.repeat(size - width(cell));
}

function tableLines(table) {
  const widths = table.columns.map((column, k) => Math.max(width(column), ...table.rows.map((row) => width(row[k]))));
  const line = (cells) => cells.map((cell, k) => pad(cell, widths[k])).join('  ').replace(/ +$/, '');
  return [line(table.columns), widths.map((size) => '-'.repeat(size)).join('  '), ...table.rows.map(line)];
}

function checkNames(candidates) {
  if (!Array.isArray(candidates) || candidates.length < MIN_CANDIDATES || candidates.length > MAX_CANDIDATES) {
    fail('an explanation needs between 2 and 64 candidate names');
  }
  const names = candidates.map((name) => checkText(name, 'a candidate name', MAX_NAME_LENGTH));
  if (new Set(names).size !== names.length) fail('two candidates have the same name');
  return names;
}

/**
 * Check an explanation object and return `{ title, sections, text }`.
 * Throws TallyViewError unless `obj` has exactly the keys and types Python's
 * `Explanation.to_obj()` produces.
 */
export function tallyView(obj) {
  const keys = ['candidates', 'facts', 'rule_labels', 'sections', 'title', 'version'];
  if (!isObject(obj) || !hasExactKeys(obj, keys)) fail('not an explanation object');
  if (obj.version !== FORMAT_VERSION) fail('unsupported explanation version');
  const title = checkText(obj.title, 'the title', MAX_NAME_LENGTH);
  const names = checkNames(obj.candidates);
  const labels = obj.rule_labels;
  if (!isObject(labels) || !hasExactKeys(labels, RULES)) fail('an explanation needs one label per rule');
  for (const rule of RULES) checkText(labels[rule], 'a rule label', MAX_NAME_LENGTH);
  const facts = obj.facts;
  if (!isObject(facts)) fail('the facts of an explanation must be an object');
  if (!Array.isArray(obj.sections) || obj.sections.length < 1 || obj.sections.length > MAX_SECTIONS) {
    fail(`an explanation has between 1 and ${MAX_SECTIONS} sections`);
  }
  const sections = [];
  const lines = [title, '='.repeat(width(title))];
  for (const entry of obj.sections) {
    if (!isObject(entry) || !hasExactKeys(entry, ['heading', 'id', 'notes', 'paragraphs', 'table'])) {
      fail('malformed section');
    }
    const heading = checkText(entry.heading, 'a heading', MAX_NAME_LENGTH);
    const paragraphs = checkLines(entry.paragraphs, 'a paragraph');
    const notes = checkLines(entry.notes, 'a note');
    let table = null;
    if (entry.table !== null) {
      if (typeof entry.table !== 'string' || !TABLE_BUILDERS.has(entry.table)) fail('unknown table');
      table = TABLE_BUILDERS.get(entry.table)(facts, names, labels);
    }
    sections.push({ id: checkText(entry.id, 'a section id', MAX_NAME_LENGTH), heading, paragraphs, table, notes });
    lines.push('', heading, '-'.repeat(width(heading)), ...paragraphs);
    if (table !== null) lines.push('', ...tableLines(table));
    if (notes.length > 0) lines.push('', ...notes);
  }
  return { title, sections, text: `${lines.join('\n')}\n` };
}

/** The plain-text form of an explanation object; see tallyView. */
export function tallyText(obj) {
  return tallyView(obj).text;
}
