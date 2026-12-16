"""Counting rules for ranked ballots: pure, deterministic, integers only.

``tally(rule, n_candidates, rankings=... | pairwise=..., tie_seed=...)`` is
the entry point the chain uses; everything else is exported so that a result
can be re-derived and inspected piece by piece.  Nothing in this package
touches cryptography, the clock, ``random`` or floating point.

docs/TALLY_RULES.md says exactly which variant of each rule is implemented,
how it differs from the common alternatives, when ``condorcet_irv`` and
``irv`` elect different candidates, and where the tie-break seed (which every
call must supply) should come from.
"""

from .ballots import (
    MAX_BALLOTS,
    MAX_CANDIDATES,
    MIN_CANDIDATES,
    check_candidate_count,
    group_rankings,
    is_complete,
    normalise_rankings,
    validate_ranking,
)
from .borda import borda, borda_from_rankings, borda_scores, borda_scores_from_pairwise
from .condorcet import (
    condorcet_winner,
    copeland,
    minimax,
    ranked_pairs,
    schulze,
    smith_set,
    strongest_paths,
)
from .irv import IRVResult, IRVRound, irv
from .median import find_single_peaked_axis, is_single_peaked, median_peak
from .pairwise import pairwise_ballots, pairwise_matrix, validate_pairwise
from .rules import DEFAULT_RULE, RANKING_ONLY_RULES, RULES, TallyResult, rule_needs_rankings, tally
from .ties import TIE_TAG, RuleOutcome, tie_order

__all__ = [
    "DEFAULT_RULE",
    "IRVResult",
    "IRVRound",
    "MAX_BALLOTS",
    "MAX_CANDIDATES",
    "MIN_CANDIDATES",
    "RANKING_ONLY_RULES",
    "RULES",
    "RuleOutcome",
    "TIE_TAG",
    "TallyResult",
    "borda",
    "borda_from_rankings",
    "borda_scores",
    "borda_scores_from_pairwise",
    "check_candidate_count",
    "condorcet_winner",
    "copeland",
    "find_single_peaked_axis",
    "group_rankings",
    "irv",
    "is_complete",
    "is_single_peaked",
    "median_peak",
    "minimax",
    "normalise_rankings",
    "pairwise_ballots",
    "pairwise_matrix",
    "ranked_pairs",
    "rule_needs_rankings",
    "schulze",
    "smith_set",
    "strongest_paths",
    "tally",
    "tie_order",
    "validate_pairwise",
    "validate_ranking",
]
