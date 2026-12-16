// Turn a tally result (medivote/tally/rules.py `Result.to_obj()`, as the node
// sends it) into what the page shows: pure functions, no DOM.
//
// The pairwise table is checked for shape, and the Condorcet winner is
// recomputed from it here: if the node's `condorcet_winner` contradicts its
// own table, the summary says so.  Whether the table itself is right is a
// matter of verifying the tally, which this page does not do.

// An explanation of the count (medivote/tally/report.py `Explanation.to_obj()`)
// is laid out by web/js/medivote/tallyview.mjs.  Its wording is written in
// Python and travels in the object, so this page cannot check the sentences;
// `explainedResult` checks what can be checked (the numbers the sentences are
// about are the ones of the result on the chain) and the page says the rest.

import { TallyViewError, tallyView } from '../js/medivote/tallyview.mjs';

const isCount = (value) => Number.isSafeInteger(value) && value >= 0;
const isObject = (value) => value !== null && typeof value === 'object' && !Array.isArray(value);
const sameJson = (a, b) => JSON.stringify(a ?? null) === JSON.stringify(b ?? null);

export const MAX_EXPLANATION_CHARS = 1024 * 1024;

/** The candidate who beats every other one head to head in `matrix`, or `null`. */
export function condorcetWinner(matrix) {
  const n = matrix.length;
  for (let i = 0; i < n; i++) {
    let beatsAll = true;
    for (let j = 0; j < n && beatsAll; j++) if (j !== i && !(matrix[i][j] > matrix[j][i])) beatsAll = false;
    if (beatsAll) return i;
  }
  return null;
}

function candidateOrNull(value, n) {
  return Number.isSafeInteger(value) && value >= 0 && value < n ? value : null;
}

/**
 * `{ok: false, problem}` if `result` does not have the expected form for
 * these candidates, else
 * `{ok: true, rule, ballots, winner, condorcet, irv, irvDiffers, tieBroken,
 *   table: {columns, rows}, sentences, warnings}`
 * where `winner`, `condorcet` and `irv` are candidate names or `null`, and
 * `sentences` say the outcome in plain words.
 */
export function summariseResult(result, candidates) {
  const n = candidates.length;
  if (result === null || typeof result !== 'object' || Array.isArray(result)) return { ok: false, problem: 'There is no result yet.' };
  const matrix = result.pairwise;
  if (!Array.isArray(matrix) || matrix.length !== n || !matrix.every((row) => Array.isArray(row) && row.length === n && row.every(isCount))) {
    return { ok: false, problem: 'The result the node sent has no pairwise table for these candidates.' };
  }
  const name = (index) => (index === null ? null : candidates[index]);
  const winner = candidateOrNull(result.winner, n);
  const stated = candidateOrNull(result.condorcet_winner, n);
  const computed = condorcetWinner(matrix);
  const irv = candidateOrNull(result.irv_winner, n);
  const warnings = [];
  if (stated !== computed) {
    warnings.push("The node's stated Condorcet winner does not follow from its own pairwise table. Do not rely on this result.");
  }
  const sentences = [];
  sentences.push(winner === null ? 'The node reports no winner.' : `Winner: ${name(winner)}.`);
  if (computed !== null) {
    sentences.push(`${name(computed)} beats every other candidate head to head (a Condorcet winner, the outcome the median voter prefers).`);
  } else {
    sentences.push('No candidate beats every other candidate head to head: there is no Condorcet winner (the preferences form a cycle or a tie).');
  }
  let irvDiffers = null;
  if (irv !== null) {
    irvDiffers = computed !== null ? irv !== computed : winner !== null ? irv !== winner : null;
    if (computed !== null && irv !== computed) {
      sentences.push(`Instant runoff would pick someone else: ${name(irv)}.`);
    } else if (computed !== null) {
      sentences.push(`Instant runoff picks the same candidate: ${name(irv)}.`);
    } else {
      sentences.push(`Instant runoff picks ${name(irv)}.`);
    }
  } else {
    sentences.push('The node reports no instant-runoff winner (this needs the full rankings, which a pairwise election does not have).');
  }
  const tieBroken = result.tie_broken === true || (isObject(result.tally) && result.tally.tie_broken === true);
  if (tieBroken) sentences.push('A tie was broken by the published tie-break rule.');
  const rows = matrix.map((row, i) => ({
    name: candidates[i],
    cells: row.map((count, j) => (i === j ? null : { count, against: matrix[j][i], wins: count > matrix[j][i] })),
  }));
  return {
    ok: true,
    rule: typeof result.rule === 'string' ? result.rule.slice(0, 32) : null,
    ballots: isCount(result.ballots) ? result.ballots : null,
    winner: name(winner),
    condorcet: name(computed),
    irv: name(irv),
    irvDiffers,
    tieBroken,
    table: { columns: Array.from(candidates), rows },
    sentences,
    warnings,
  };
}

/**
 * One plain sentence or two on whether the head-to-head winner and the
 * instant-runoff winner are the same candidate, from a `summariseResult`
 * summary (so from the numbers of the result itself).
 */
export function agreementSentence(summary) {
  const { condorcet, irv } = summary;
  if (irv === null) {
    return 'This cannot be said for this election: there is no instant-runoff count. (An instant runoff needs every ballot\'s ranking, and a pairwise election never opens single rankings.)';
  }
  if (condorcet === null) {
    return `There is nobody to compare: no candidate wins every head-to-head contest. An instant runoff elects ${irv}.`;
  }
  if (condorcet === irv) {
    return `Yes, they are the same person. ${condorcet} wins every head-to-head contest, and an instant runoff elects ${irv} too.`;
  }
  return `No, they are different people. ${condorcet} wins every head-to-head contest, but an instant runoff elects ${irv}. The counting rule decides this election.`;
}

/** The text of an explanation file as an object: `{ok: true, obj}` or `{ok: false, problem}`. */
export function parseExplanation(text) {
  if (typeof text !== 'string' || text.length > MAX_EXPLANATION_CHARS) return { ok: false, problem: 'The explanation file is too large.' };
  try {
    return { ok: true, obj: JSON.parse(text) };
  } catch (error) {
    return { ok: false, problem: 'The explanation file is not JSON.' };
  }
}

// What an explanation states as facts, and where the stored result (docs/TRANSACTIONS.md,
// "The result") says the same thing: at its top level, or in its `tally`.
const COMPARED = [
  ['pairwise', 'the head-to-head table'],
  ['winner', 'the winner'],
  ['condorcet_winner', 'the head-to-head winner'],
  ['irv_winner', 'the instant-runoff winner'],
  ['rule', 'the counting rule'],
];
const COMPARED_IN_TALLY = [
  ['ballots', 'the number of ballots counted'],
  ['ranking', 'the order of finish'],
  ['tie_broken', 'whether a tie was broken'],
  ['n_candidates', 'the number of candidates'],
];

/**
 * Lay out an explanation with tallyview.mjs and compare it with the result
 * the page already has (`result`, as the node sent it and the page checked
 * it, and `candidates`, the names of the verified election definition).
 *
 * `{ok: false, problem}` when the object is not an explanation, or is about
 * other candidates or other numbers than this result: such an explanation is
 * not shown at all.  Else `{ok: true, title, sections, agreement, text}`:
 * `sections` as tallyView gives them, and `agreement` the paragraphs that say
 * whether the head-to-head winner and the instant-runoff winner are the same
 * candidate (empty if the explanation has no such section).
 *
 * What this does not show: that the sentences say what the numbers say.  They
 * were written by the counting software; whoever shows them must say where
 * the explanation came from.
 */
export function explainedResult(explanation, result, candidates) {
  let view;
  try {
    view = tallyView(explanation);
  } catch (error) {
    if (!(error instanceof TallyViewError)) throw error;
    return { ok: false, problem: `This is not an explanation of a count: ${error.message}.` };
  }
  if (!isObject(result) || !Array.isArray(result.pairwise)) return { ok: false, problem: 'There is no result on the chain to compare the explanation with.' };
  const facts = explanation.facts;
  const differs = [];
  if (!sameJson(explanation.candidates, Array.from(candidates))) differs.push('the candidates');
  for (const [key, what] of COMPARED) {
    if (key !== 'pairwise' && key !== 'winner' && !Object.hasOwn(result, key)) continue;
    if (!sameJson(facts[key], result[key])) differs.push(what);
  }
  if (isObject(result.tally)) {
    for (const [key, what] of [...COMPARED, ...COMPARED_IN_TALLY]) {
      if (Object.hasOwn(result.tally, key) && !sameJson(facts[key], result.tally[key]) && !differs.includes(what)) differs.push(what);
    }
  }
  // The paragraph on agreement is about these two candidates: its kind must fit them.
  const head = facts.condorcet_winner ?? null;
  const runoff = facts.irv_winner ?? null;
  const status = isObject(facts.agreement) ? facts.agreement.status : undefined;
  if (head !== null && runoff !== null && status !== (head === runoff ? 'same' : 'different')) differs.push('whether the two winners are the same candidate');
  if (differs.length > 0) {
    return { ok: false, problem: `This explanation is not about the result on the chain. It differs in: ${differs.join('; ')}.` };
  }
  const agreement = view.sections.filter((section) => section.id === 'agreement').flatMap((section) => section.paragraphs);
  return { ok: true, title: view.title, sections: view.sections, agreement, text: view.text };
}
