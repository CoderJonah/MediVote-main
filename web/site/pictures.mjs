// The drawings: voters on a line, head-to-head bars, and the rounds of a
// runoff.  Each is made of ordinary elements that carry their own text, so
// there is nothing in a picture that is not also there to be read.
//
// Colour never says anything alone, and none of the colours is one that a
// party uses: the marked choice is gold, everything else is ink.

import { firstChoices, headToHeadWinner, instantRunoff, middleVoter, pairwiseMatrix } from './count.mjs';
import { plural } from './words.mjs';

/** Five dots on a line, the middle one filled: the mark of the site. */
export function mark(site) {
  const { s } = site;
  const dot = (cx, r, name) => s('circle', { cx, cy: 12, r, class: name });
  return s('svg', { viewBox: '0 0 60 24', class: 'mark', 'aria-hidden': 'true', focusable: 'false' }, s('path', { d: 'M4 12H56', class: 'mark-line' }), dot(6, 3.2, 'mark-dot'), dot(17, 3.2, 'mark-dot'), dot(30, 8, 'mark-middle'), dot(43, 3.2, 'mark-dot'), dot(54, 3.2, 'mark-dot'));
}

/**
 * Voters standing on a line at their favourite.  `counts[i]` voters stand at
 * `labels[i]`; `winner` is the marked stop; with `showMiddle` the voter in the
 * middle of the line is marked too.
 */
export function voterLine(site, { labels, counts, winner = null, showMiddle = false }) {
  const { h } = site;
  const middle = showMiddle ? middleVoter(counts) : null;
  let before = 0;
  const stops = labels.map((label, i) => {
    const start = before;
    before += counts[i];
    const dots = Array.from({ length: counts[i] }, (_, k) => {
      // Lined up from left to right, the middle voter is number `middle.voter`.
      const isMiddle = middle !== null && start + k + 1 === middle.voter;
      return h('span', { class: `dot${isMiddle ? ' dot-middle' : ''}` });
    });
    return h('div', { class: `stop${i === winner ? ' stop-winner' : ''}` }, h('div', { class: 'dots' }, dots), h('div', { class: 'stop-label' }, h('b', {}, label), h('span', {}, String(counts[i])), i === winner ? h('span', { class: 'stop-tag' }, 'wins') : null));
  });
  const said = labels.map((label, i) => `${label}: ${plural(counts[i], 'voter')}`).join(', ');
  const extra = `${winner === null ? '' : ` ${labels[winner]} wins.`}${middle === null ? '' : ` The voter in the middle prefers ${labels[middle.choice]}.`}`;
  return h('div', { class: 'line', role: 'img', 'aria-label': `Voters by their favourite. ${said}.${extra}` }, stops);
}

/** One comparison: two names, two numbers, and a bar split between them. */
export function versus(site, a, b, forA, forB) {
  const { h, s } = site;
  const total = forA + forB;
  const share = total === 0 ? 50 : (100 * forA) / total;
  const winner = forA > forB ? 'a' : forB > forA ? 'b' : null;
  const side = (name, count, key) => h('span', { class: `versus-side${winner === key ? ' versus-wins' : ''}` }, h('b', {}, `${name}:`), ' ', h('span', { class: 'number' }, String(count)), winner === key ? h('span', { class: 'said' }, ' (wins)') : null);
  return h(
    'li',
    { class: 'versus' },
    h('div', { class: 'versus-names' }, side(a, forA, 'a'), side(b, forB, 'b')),
    s(
      'svg',
      { viewBox: '0 0 100 8', preserveAspectRatio: 'none', class: 'bar', 'aria-hidden': 'true', focusable: 'false' },
      s('rect', { x: 0, y: 0, width: 100, height: 8, class: winner === 'b' ? 'bar-win' : 'bar-lose' }),
      s('rect', { x: 0, y: 0, width: share, height: 8, class: winner === 'a' ? 'bar-win' : 'bar-lose-a' }),
      s('rect', { x: Math.max(0, share - 0.4), y: 0, width: 0.8, height: 8, class: 'bar-gap' }),
    ),
  );
}

/** Every comparison in `matrix`, those of `first` (the marked choice) on top. */
export function comparisons(site, names, matrix, first = null) {
  const { h } = site;
  const pairs = [];
  for (let i = 0; i < names.length; i++) for (let j = i + 1; j < names.length; j++) pairs.push(j === first ? [j, i] : [i, j]);
  const row = ([i, j]) => versus(site, names[i], names[j], matrix[i][j], matrix[j][i]);
  const top = pairs.filter(([i]) => i === first);
  const rest = pairs.filter(([i]) => i !== first);
  if (top.length === 0 || rest.length === 0) return h('ul', { class: 'versus-list' }, pairs.map(row));
  return h('div', {}, h('ul', { class: 'versus-list' }, top.map(row)), h('details', {}, h('summary', {}, rest.length === 1 ? 'The other comparison' : `The other ${plural(rest.length, 'comparison')}`), h('ul', { class: 'versus-list' }, rest.map(row))));
}

/** The rounds of an instant runoff as a table, one row per choice. */
export function roundsTable(site, names, rounds, caption) {
  const { h } = site;
  const last = rounds[rounds.length - 1];
  const cell = (round, choice) => {
    const count = round.counts[choice];
    if (count === null) return h('td', { class: 'gone' }, h('span', { class: 'said' }, 'out'), h('span', { 'aria-hidden': 'true' }, '·'));
    const out = round.eliminated === choice;
    const won = round === last && round.eliminated === null && count >= round.threshold;
    return h('td', { class: won ? 'won' : out ? 'out' : null }, String(count), won ? h('small', {}, ' wins') : out ? h('small', {}, ' out') : null);
  };
  return h(
    'div',
    { class: 'scroll', tabindex: '0', role: 'region', 'aria-label': caption },
    h(
      'table',
      {},
      h('caption', {}, caption),
      h('thead', {}, h('tr', {}, h('th', { scope: 'col' }, 'Choice'), rounds.map((round) => h('th', { scope: 'col' }, `Round ${round.round}`)))),
      h(
        'tbody',
        {},
        names.map((name, choice) => h('tr', {}, h('th', { scope: 'row' }, name), rounds.map((round) => cell(round, choice)))),
        rounds.some((round) => round.exhausted > 0) ? h('tr', {}, h('th', { scope: 'row' }, 'No choice left'), rounds.map((round) => h('td', {}, String(round.exhausted)))) : null,
      ),
    ),
  );
}

/** The rankings of voters who stand on a line and like nearer stops better. */
export function rankingsOnALine(counts) {
  const n = counts.length;
  const rankings = [];
  counts.forEach((count, stop) => {
    for (let voter = 0; voter < count; voter++) {
      // Two stops equally far away: one voter leans left, the next leans right.
      const lean = voter % 2 === 0 ? -1 : 1;
      const rank = (i) => 2 * Math.abs(i - stop) + (i === stop ? 0 : Math.sign(i - stop) === lean ? 0 : 1);
      rankings.push(Array.from({ length: n }, (_, i) => i).sort((a, b) => rank(a) - rank(b)));
    }
  });
  return rankings;
}

/** What three ways of counting make of the same rankings. */
export function threeWays(rankings, n) {
  const first = firstChoices(rankings, n);
  const most = Math.max(...first);
  const leaders = first.flatMap((count, i) => (count === most && count > 0 ? [i] : []));
  const matrix = pairwiseMatrix(rankings, n);
  const runoff = instantRunoff(rankings, n);
  return { first, plurality: leaders.length === 1 ? leaders[0] : null, matrix, headToHead: headToHeadWinner(matrix), runoff };
}

// The 31 ballots of the practice election "How late should the town library
// stay open?": five closing times on a line, and three ways of counting that
// elect three different ones.
export const LIBRARY = Object.freeze({
  labels: Object.freeze(['6 PM', '7 PM', '8 PM', '9 PM', '10 PM']),
  groups: Object.freeze([
    [9, [0, 1, 2, 3, 4]],
    [3, [1, 0, 2, 3, 4]],
    [3, [2, 1, 3, 0, 4]],
    [4, [2, 3, 1, 4, 0]],
    [2, [3, 2, 4, 1, 0]],
    [3, [3, 4, 2, 1, 0]],
    [7, [4, 3, 2, 1, 0]],
  ]),
});
export const libraryRankings = () => LIBRARY.groups.flatMap(([count, ranking]) => Array.from({ length: count }, () => ranking));

/** The same voters, counted three ways, with a switch between them. */
export function threeWaysPicture(site) {
  const { h } = site;
  const names = LIBRARY.labels;
  const rankings = libraryRankings();
  const { first, plurality, matrix, headToHead, runoff } = threeWays(rankings, names.length);
  const lastRound = runoff.rounds[runoff.rounds.length - 1];
  const loser = lastRound.counts.findIndex((count, i) => count !== null && i !== runoff.winner);
  const ways = [
    { key: 'head', label: 'Head to head', winner: headToHead, middle: true, line: `${names[headToHead]} beats every other time one to one. The voter in the middle of the line picked it.` },
    { key: 'runoff', label: 'Instant runoff', winner: runoff.winner, middle: false, line: `${names[headToHead]} drops out in round 3 with 9 votes. ${names[runoff.winner]} then beats ${names[loser]}, ${lastRound.counts[runoff.winner]} to ${lastRound.counts[loser]}.` },
    { key: 'most', label: 'Most first choices', winner: plurality, middle: false, line: `${names[plurality]} has the most first choices, ${first[plurality]} of ${rankings.length}. ${plural(matrix[headToHead][plurality], 'voter')} would rather have ${names[headToHead]}.` },
  ];
  const picture = h('div', { class: 'three-picture' });
  const words = h('p', { class: 'three-words', role: 'status' });
  const buttons = ways.map((way) => h('button', { type: 'button', class: 'chip', id: `way-${way.key}`, 'aria-pressed': 'false', on: { click: () => choose(way) } }, way.label));
  function choose(way) {
    site.fill(picture, voterLine(site, { labels: names, counts: first, winner: way.winner, showMiddle: way.middle }));
    site.fill(words, way.line);
    buttons.forEach((button, i) => button.setAttribute('aria-pressed', String(ways[i] === way)));
  }
  choose(ways[0]);
  return h('figure', { class: 'three' }, h('figcaption', {}, 'The same 31 ballots, counted three ways. How late should the library stay open?'), h('div', { class: 'chips', role: 'group', 'aria-label': 'Way of counting' }, buttons), picture, words);
}
