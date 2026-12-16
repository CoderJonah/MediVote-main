// Turn a tally result (medivote/tally/rules.py `Result.to_obj()`, as the node
// sends it) into what the page shows: pure functions, no DOM.
//
// The pairwise table is checked for shape, and the Condorcet winner is
// recomputed from it here: if the node's `condorcet_winner` contradicts its
// own table, the summary says so.  Whether the table itself is right is a
// matter of verifying the tally, which this page does not do.

const isCount = (value) => Number.isSafeInteger(value) && value >= 0;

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
  if (result.tie_broken === true) sentences.push('A tie was broken by the published tie-break rule.');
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
    tieBroken: result.tie_broken === true,
    table: { columns: Array.from(candidates), rows },
    sentences,
    warnings,
  };
}
