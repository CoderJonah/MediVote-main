// The ranking a voter is building: pure functions, no DOM.
//
// A state is `{n, ranked}`: `ranked` lists candidate indices, most preferred
// first.  Nothing is ranked at the start, so no candidate gains from being
// listed first.  Every function returns a new state and leaves its argument
// alone; a move that is not possible returns the same state.

function assertState(state) {
  if (!state || !Number.isSafeInteger(state.n) || !Array.isArray(state.ranked)) throw new TypeError('not a ranking state');
}

/** The empty ranking for `n` candidates. */
export function emptyRanking(n) {
  if (!Number.isSafeInteger(n) || n < 2 || n > 64) throw new RangeError('between 2 and 64 candidates');
  return Object.freeze({ n, ranked: Object.freeze([]) });
}

const make = (state, ranked) => Object.freeze({ n: state.n, ranked: Object.freeze(ranked) });
const isCandidate = (state, candidate) => Number.isSafeInteger(candidate) && candidate >= 0 && candidate < state.n;

/** Candidates not ranked yet, in ballot order. */
export function unranked(state) {
  assertState(state);
  const out = [];
  for (let candidate = 0; candidate < state.n; candidate++) if (!state.ranked.includes(candidate)) out.push(candidate);
  return out;
}

/** Rank `candidate` last (after everyone ranked so far). */
export function add(state, candidate) {
  assertState(state);
  if (!isCandidate(state, candidate) || state.ranked.includes(candidate)) return state;
  return make(state, [...state.ranked, candidate]);
}

/** Take `candidate` out of the ranking. */
export function remove(state, candidate) {
  assertState(state);
  if (!state.ranked.includes(candidate)) return state;
  return make(state, state.ranked.filter((item) => item !== candidate));
}

function swap(state, candidate, offset) {
  assertState(state);
  const at = state.ranked.indexOf(candidate);
  const to = at + offset;
  if (at < 0 || to < 0 || to >= state.ranked.length) return state;
  const ranked = Array.from(state.ranked);
  [ranked[at], ranked[to]] = [ranked[to], ranked[at]];
  return make(state, ranked);
}

/** Move `candidate` one place towards the top. */
export const moveUp = (state, candidate) => swap(state, candidate, -1);
/** Move `candidate` one place towards the bottom. */
export const moveDown = (state, candidate) => swap(state, candidate, 1);

/** The 1-based place of `candidate`, or 0 if it is not ranked. */
export function placeOf(state, candidate) {
  assertState(state);
  return state.ranked.indexOf(candidate) + 1;
}

/**
 * Why this ranking cannot be cast in an election, in plain words, or `null`
 * if it can.  A ranking may be incomplete (and even empty: a blank ballot)
 * only when the election allows truncation.
 */
export function rankingProblem(state, allowTruncation) {
  assertState(state);
  const missing = state.n - state.ranked.length;
  if (missing > 0 && !allowTruncation) {
    return missing === 1
      ? 'This election needs every candidate ranked: 1 candidate is not ranked yet.'
      : `This election needs every candidate ranked: ${missing} candidates are not ranked yet.`;
  }
  return null;
}

/** One sentence saying what the ranking is now (for a screen reader's live region and the review). */
export function describeRanking(state, names) {
  assertState(state);
  if (state.ranked.length === 0) return 'No candidate is ranked.';
  const parts = state.ranked.map((candidate, i) => `${i + 1}: ${names[candidate]}`);
  const rest = state.n - state.ranked.length;
  return `Your ranking: ${parts.join('; ')}.` + (rest > 0 ? ` Not ranked: ${rest}.` : '');
}
