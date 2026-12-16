"""The tally rules an election can choose from, and the one entry point.

:func:`tally` turns ballots into a :class:`TallyResult`.  It is a pure
function of its arguments: the same rule, candidates, multiset of ballots (or
pairwise matrix) and tie-break seed give the same ``to_obj()`` on every
machine, whatever order the ballots arrive in.

Which rule needs what (see docs/ARCHITECTURE.md, section 4):

=================  ==========  ================================================
rule               needs       winner
=================  ==========  ================================================
``condorcet_irv``  rankings    the Condorcet winner if there is one, otherwise
                               the instant-runoff winner
``irv``            rankings    instant runoff (:mod:`medivote.tally.irv`)
``ranked_pairs``   matrix      Tideman (:mod:`medivote.tally.condorcet`)
``schulze``        matrix      Schulze, winning votes
``minimax``        matrix      smallest worst defeat, winning votes
``copeland``       matrix      victories minus defeats
``borda``          matrix      Borda count (:mod:`medivote.tally.borda`)
=================  ==========  ================================================

Whatever the rule, every result also reports the pairwise matrix, the
Condorcet winner if any, and (when rankings were supplied) the instant-runoff
winner with its full count under ``details["irv"]``, and says whether the two
agree.

Exactly which variant of each rule this is, and how the alternatives differ,
is stated in the docstring of the module that implements it and, with worked
examples, in docs/TALLY_RULES.md.  Two things about ``condorcet_irv``:

* It differs from ``irv`` exactly when some candidate beats every other head
  to head and instant runoff eliminates that candidate (the "centre
  squeeze").  When there is no such candidate the two are the same count,
  tie-breaks included.
* Its fallback is plain instant runoff over *all* candidates.  It is not
  "Smith//IRV" (instant runoff among the Smith set only), nor Tideman's
  alternative method, nor Benham's method.  So when there is no Condorcet
  winner it can elect a candidate outside the Smith set, which needs at
  least five candidates unless some pair of candidates ties exactly.  It
  never elects a candidate who loses to every other head to head.

Ties
----
Every exact tie is resolved by ``tie_order(n_candidates, tie_seed)``
(:mod:`medivote.tally.ties`); a candidate earlier in that order gets the
better outcome.  Each rule's docstring says where it can be consulted.
The seed has to be passed: an empty ``tie_seed`` (the default) raises
:class:`TallyError` unless ``allow_unseeded=True`` is given, because without
a seed the order is a public constant that favours the first candidates.
The check is made before anything is counted, whether or not the ballots
turn out to contain a tie.
``TallyResult.tie_broken`` is True exactly when that order decided something
in the rule's own outcome (``winner``, ``ranking``, or the rule's entries in
``details``), even if it was only the order of two candidates nobody voted
for.  If it is False those are the same for every seed.  The instant-runoff
comparison carried along for a rule other than ``irv`` and ``condorcet_irv``
keeps its own flag, ``details["irv"]["tie_broken"]``.

``details["winner_tie_broken"]`` answers the narrower question people ask of
a result: could the seed have decided *who won*?  If it is False the winner
is the same for every seed.  It is exact for Schulze, minimax, Copeland and
Borda, and errs on the side of True for instant runoff and ranked pairs.

No preferences
--------------
If no ballot prefers anyone to anyone (no ballots, or only blank ones) there
is nothing to break a tie between, so ``winner`` is ``None``, ``ranking`` is
empty and ``tie_broken`` is False.  A winner is never drawn from the seed
alone.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Callable, Sequence

from ..errors import TallyError
from .ballots import check_candidate_count, group_rankings, normalise_rankings
from .borda import count_borda, row_sums
from .condorcet import (
    count_copeland,
    count_minimax,
    count_ranked_pairs,
    count_schulze,
    find_condorcet_winner,
    find_smith_set,
)
from .irv import IRVResult, count_irv
from .pairwise import Matrix, pairwise_ballots, pairwise_counts, validate_pairwise
from .ties import RuleOutcome, check_tie_seed, tie_order

RULES: tuple[str, ...] = ("condorcet_irv", "irv", "ranked_pairs", "schulze", "minimax", "copeland", "borda")
RANKING_ONLY_RULES: tuple[str, ...] = ("condorcet_irv", "irv")
DEFAULT_RULE = "condorcet_irv"


def _check_rule(rule: Any) -> str:
    if not isinstance(rule, str) or rule not in RULES:
        raise TallyError("unknown tally rule")
    return rule


def rule_needs_rankings(rule: str) -> bool:
    """True if ``rule`` cannot be computed from a pairwise matrix alone."""
    return _check_rule(rule) in RANKING_ONLY_RULES


def _plain(value: Any) -> Any:
    """Deep copy made only of what canonical JSON can carry."""
    if value is None or isinstance(value, (bool, int, str)):
        return value
    if isinstance(value, (list, tuple)):
        return [_plain(item) for item in value]
    if isinstance(value, dict) and all(isinstance(key, str) for key in value):
        return {key: _plain(item) for key, item in value.items()}
    raise TallyError(f"a tally result cannot carry a {type(value).__name__}")


@dataclass(frozen=True)
class TallyResult:
    """The outcome of one tally.  Build it with :func:`tally`.

    * ``ballots`` - with rankings, how many were supplied (blank ones
      included); with only a matrix, the largest number of preferences
      recorded for any one pair, which is the number of ballots when every
      ranking was complete and a lower bound otherwise.
    * ``winner`` - ``None`` only when no ballot expresses a preference.
    * ``ranking`` - every candidate, ``winner`` first (empty when ``winner``
      is ``None``): the rule's own social order where it defines one
      (ranked pairs, Schulze, the score order of minimax, Copeland and
      Borda), the order of finish for ``irv``, and for ``condorcet_irv`` the
      Condorcet winner followed by the others in their instant-runoff order.
    * ``pairwise`` - ``pairwise[i][j]`` ballots prefer ``i`` to ``j``.
    * ``condorcet_winner`` - beats every other candidate strictly, or ``None``.
    * ``irv_winner`` - ``None`` when only a matrix was supplied (or there is
      no instant-runoff winner because no ballot ranks anybody).
    * ``winners_agree`` - ``condorcet_winner == irv_winner`` when both exist,
      else ``None``.
    * ``tie_broken`` - the tie-break order decided something in the rule's
      outcome (see the module docstring).
    * ``details`` - rule-specific, canonical-JSON-safe; treat it as read-only.
    """

    rule: str
    n_candidates: int
    ballots: int
    winner: int | None
    ranking: tuple[int, ...]
    pairwise: tuple[tuple[int, ...], ...]
    condorcet_winner: int | None
    irv_winner: int | None
    winners_agree: bool | None
    tie_broken: bool
    details: dict[str, Any] = field(hash=False)

    def to_obj(self) -> dict[str, Any]:
        """A canonical-JSON-safe dict; identical on every node for identical input."""
        return {
            "ballots": self.ballots,
            "condorcet_winner": self.condorcet_winner,
            "details": _plain(self.details),
            "irv_winner": self.irv_winner,
            "n_candidates": self.n_candidates,
            "pairwise": [list(row) for row in self.pairwise],
            "ranking": list(self.ranking),
            "rule": self.rule,
            "tie_broken": self.tie_broken,
            "winner": self.winner,
            "winners_agree": self.winners_agree,
        }


def _count_condorcet_irv(m: Matrix, irv_result: IRVResult) -> RuleOutcome:
    """The Condorcet winner if there is one, otherwise the instant-runoff winner.

    The ranking is the instant-runoff order of finish with the Condorcet
    winner, if any, moved to the front.  ``tie_broken`` is the instant-runoff
    count's flag: with a Condorcet winner the seed can no longer change who
    wins (``details["method"]`` is then ``"condorcet"``), only the order
    behind them.
    """
    champion = find_condorcet_winner(m)
    details: dict[str, Any] = {
        "method": "irv" if champion is None else "condorcet",
        "smith_set": list(find_smith_set(m)),
        "winner_tie_broken": champion is None and irv_result.winner_tie_broken,
    }
    if champion is None:
        return RuleOutcome(irv_result.winner, irv_result.ranking, irv_result.tie_broken, details)
    ranking = (champion, *(c for c in irv_result.ranking if c != champion))
    return RuleOutcome(champion, ranking, irv_result.tie_broken, details)


_MATRIX_RULES: dict[str, Callable[[Matrix, Sequence[int]], RuleOutcome]] = {
    "ranked_pairs": count_ranked_pairs,
    "schulze": count_schulze,
    "minimax": count_minimax,
    "copeland": count_copeland,
    "borda": lambda m, order: count_borda(row_sums(m), order),
}


def tally(
    rule: str,
    n_candidates: int,
    *,
    rankings: Sequence[Sequence[int]] | None = None,
    pairwise: Sequence[Sequence[int]] | None = None,
    tie_seed: bytes = b"",
    allow_unseeded: bool = False,
) -> TallyResult:
    """Count an election under ``rule``.

    Exactly one of ``rankings`` (the ballots themselves, each a possibly
    truncated or empty ranking) and ``pairwise`` (their pairwise matrix) must
    be given.  With rankings the matrix is derived.  ``condorcet_irv`` and
    ``irv`` need the rankings and raise :class:`TallyError` when only a
    matrix is given.  From a matrix alone ``borda`` is the row sums, which
    equals the usual Borda count only for complete rankings (see
    :mod:`medivote.tally.borda`).

    ``tie_seed`` decides every exact tie and must be ``bytes``, unpredictable
    and not chosen by any single party (:mod:`medivote.tally.ties`).  The
    empty seed is refused unless ``allow_unseeded=True`` (a real ``bool``).

    Raises :class:`TallyError` for an unknown rule, an illegal number of
    candidates, an invalid ranking or matrix, a seed that is not ``bytes``,
    or an empty seed without ``allow_unseeded=True``.
    """
    _check_rule(rule)
    n = check_candidate_count(n_candidates)
    check_tie_seed(tie_seed, allow_unseeded)
    if (rankings is None) == (pairwise is None):
        raise TallyError("give exactly one of rankings and pairwise")
    order = tie_order(n, tie_seed, allow_unseeded=allow_unseeded)
    irv_result: IRVResult | None = None
    if rankings is not None:
        ballots = normalise_rankings(rankings, n)
        grouped = group_rankings(ballots)
        matrix: Matrix = tuple(tuple(row) for row in pairwise_counts(grouped, n))
        count = len(ballots)
        irv_result = count_irv(grouped, n, order)
    else:
        if rule in RANKING_ONLY_RULES:
            raise TallyError(f"the {rule} rule needs the rankings, not just a pairwise matrix")
        matrix = validate_pairwise(pairwise, n)
        count = pairwise_ballots(matrix)

    if irv_result is not None and rule == "irv":
        outcome = RuleOutcome(
            irv_result.winner,
            irv_result.ranking,
            irv_result.tie_broken,
            {"winner_tie_broken": irv_result.winner_tie_broken},
        )
    elif irv_result is not None and rule == "condorcet_irv":
        outcome = _count_condorcet_irv(matrix, irv_result)
    else:
        outcome = _MATRIX_RULES[rule](matrix, order)

    details = dict(outcome.details)
    if irv_result is not None:
        details["irv"] = irv_result.to_obj()
    champion = find_condorcet_winner(matrix)
    irv_winner = None if irv_result is None else irv_result.winner
    agree = None if champion is None or irv_winner is None else champion == irv_winner
    return TallyResult(
        rule=rule,
        n_candidates=n,
        ballots=count,
        winner=outcome.winner,
        ranking=outcome.ranking,
        pairwise=matrix,
        condorcet_winner=champion,
        irv_winner=irv_winner,
        winners_agree=agree,
        tie_broken=outcome.tie_broken,
        details=details,
    )
