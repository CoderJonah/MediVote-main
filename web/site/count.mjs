// Counting ranked ballots on this device: pure functions, no page.
//
// Used in three places: the drawing that explains the median voter, the
// practice node, and "count it again here", which recounts a real election's
// published rankings and compares the outcome with the result on the chain.
// This is a second, separate implementation of two of the rules in
// medivote/tally (`irv` and `condorcet_irv`), so an agreement between the two
// says something.  It does not replace `medivote audit verify`, which checks
// the whole election and not only the arithmetic of the count.
//
// A ranking is an array of choice numbers, best first; choices left out are
// below every choice listed (docs/TALLY_RULES.md, section 2).

/** `matrix[i][j]`: how many rankings put `i` above `j`. */
export function pairwiseMatrix(rankings, n) {
  const matrix = Array.from({ length: n }, () => new Array(n).fill(0));
  for (const ranking of rankings) {
    const listed = new Set(ranking);
    ranking.forEach((choice, place) => {
      for (let later = place + 1; later < ranking.length; later++) matrix[choice][ranking[later]] += 1;
      for (let other = 0; other < n; other++) if (!listed.has(other)) matrix[choice][other] += 1;
    });
  }
  return matrix;
}

/** The choice that beats every other one to one, or `null`. */
export function headToHeadWinner(matrix) {
  const n = matrix.length;
  for (let i = 0; i < n; i++) {
    let all = true;
    for (let j = 0; j < n; j++) if (j !== i && !(matrix[i][j] > matrix[j][i])) all = false;
    if (all) return i;
  }
  return null;
}

/** How many rankings put each choice first. */
export function firstChoices(rankings, n) {
  const counts = new Array(n).fill(0);
  for (const ranking of rankings) if (ranking.length > 0) counts[ranking[0]] += 1;
  return counts;
}

/**
 * Instant runoff: `{rounds, winner, undecided}`.  Each round is
 * `{round, counts, continuing, exhausted, threshold, eliminated}` with `null`
 * for a choice that is out.  One choice goes out per round: the one with the
 * fewest votes; among equals the one with the fewest in the round before, and
 * so on back to round 1; among those still equal the one last in `order`.
 * Without an `order` such a tie stops the count: `undecided` is then true and
 * `winner` is null (the chain settles it with the election's own seed).
 */
export function instantRunoff(rankings, n, order = null) {
  const standing = new Set(Array.from({ length: n }, (_, i) => i));
  const rounds = [];
  if (!rankings.some((ranking) => ranking.length > 0)) return { rounds, winner: null, undecided: false };
  for (;;) {
    const counts = Array.from({ length: n }, (_, i) => (standing.has(i) ? 0 : null));
    let continuing = 0;
    for (const ranking of rankings) {
      const choice = ranking.find((item) => standing.has(item));
      if (choice === undefined) continue;
      counts[choice] += 1;
      continuing += 1;
    }
    const threshold = Math.floor(continuing / 2) + 1;
    const entry = { round: rounds.length + 1, counts, continuing, exhausted: rankings.length - continuing, threshold, eliminated: null };
    rounds.push(entry);
    const leader = [...standing].find((choice) => counts[choice] >= threshold);
    if (leader !== undefined) return { rounds, winner: leader, undecided: false };
    let last = [...standing];
    for (let back = rounds.length - 1; back >= 0 && last.length > 1; back--) {
      const fewest = Math.min(...last.map((choice) => rounds[back].counts[choice]));
      last = last.filter((choice) => rounds[back].counts[choice] === fewest);
    }
    if (last.length > 1) {
      if (order === null) return { rounds, winner: null, undecided: true };
      last = [last.reduce((a, b) => (order.indexOf(a) > order.indexOf(b) ? a : b))];
    }
    entry.eliminated = last[0];
    standing.delete(last[0]);
  }
}

/**
 * Do all these rankings fit on a line with the choices in the order given
 * (each has one favourite and likes choices less the further they are from
 * it, on either side)?  Only complete rankings can be judged; with a short
 * one, or none at all, the answer is false.
 */
export function fitsOnALine(rankings, n) {
  if (rankings.length === 0) return false;
  return rankings.every((ranking) => {
    if (ranking.length !== n) return false;
    let low = ranking[0];
    let high = ranking[0];
    return ranking.slice(1).every((choice) => {
      if (choice === low - 1) low = choice;
      else if (choice === high + 1) high = choice;
      else return false;
      return true;
    });
  });
}

/**
 * The favourite of the voter in the middle when the voters are lined up by
 * their favourites, for `counts[i]` voters whose favourite is choice `i` of a
 * line.  `{choice, voter, voters}` (`voter` is 1-based), or `null` for an even
 * number of voters whose middle two disagree, and for no voters.
 */
export function middleVoter(counts) {
  const voters = counts.reduce((sum, count) => sum + count, 0);
  if (voters === 0) return null;
  const at = (place) => {
    let seen = 0;
    for (let i = 0; i < counts.length; i++) {
      seen += counts[i];
      if (place <= seen) return i;
    }
    return counts.length - 1;
  };
  const lower = at(Math.floor((voters + 1) / 2));
  const upper = at(Math.ceil((voters + 1) / 2));
  return lower === upper ? { choice: lower, voter: Math.ceil(voters / 2), voters } : null;
}

/**
 * Count `rankings` again and compare with `result`, the election's result as
 * the chain has it.  `{same, differs: [what...], matrix, runoff, undecided}`.
 */
export function recount(rankings, result, n) {
  const matrix = pairwiseMatrix(rankings, n);
  const best = headToHeadWinner(matrix);
  const runoff = instantRunoff(rankings, n);
  const differs = [];
  if (result.counted !== rankings.length) differs.push('the number of ballots counted');
  if (JSON.stringify(matrix) !== JSON.stringify(result.pairwise)) differs.push('the head-to-head table');
  if (best !== (result.condorcet_winner ?? null)) differs.push('the head-to-head winner');
  if (!runoff.undecided && runoff.winner !== (result.irv_winner ?? null)) differs.push('the instant-runoff winner');
  const expected = result.rule === 'irv' ? (runoff.undecided ? undefined : runoff.winner) : result.rule === 'condorcet_irv' ? (best ?? (runoff.undecided ? undefined : runoff.winner)) : undefined;
  if (expected !== undefined && expected !== (result.winner ?? null)) differs.push('the winner');
  return { same: differs.length === 0, differs, matrix, headToHead: best, runoff, winnerChecked: expected !== undefined };
}
