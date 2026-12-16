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

from .analysis import (
    EliminationMargin,
    MarginSummary,
    PairMargin,
    RoundTie,
    RuleComparison,
    RuleTie,
    RuleWinner,
    SinglePeakedReport,
    TieReport,
    Transfer,
    WinnerAgreement,
    WinnerGroup,
    compare_rules,
    condorcet_loser,
    irv_rounds,
    irv_ties,
    irv_transfers,
    margin_summary,
    result_margins,
    single_peaked_report,
    tie_report,
    winner_agreement,
)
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
from .report import (
    Explanation,
    agreement_paragraph,
    centre_squeeze_line,
    check_candidate_names,
    explain,
    render_text,
    render_view,
)
from .rules import DEFAULT_RULE, RANKING_ONLY_RULES, RULES, TallyResult, rule_needs_rankings, tally
from .ties import TIE_TAG, RuleOutcome, tie_order

__all__ = [
    "DEFAULT_RULE",
    "EliminationMargin",
    "Explanation",
    "IRVResult",
    "IRVRound",
    "MAX_BALLOTS",
    "MAX_CANDIDATES",
    "MIN_CANDIDATES",
    "MarginSummary",
    "PairMargin",
    "RANKING_ONLY_RULES",
    "RULES",
    "RoundTie",
    "RuleComparison",
    "RuleOutcome",
    "RuleTie",
    "RuleWinner",
    "SinglePeakedReport",
    "TIE_TAG",
    "TallyResult",
    "TieReport",
    "Transfer",
    "WinnerAgreement",
    "WinnerGroup",
    "agreement_paragraph",
    "borda",
    "borda_from_rankings",
    "borda_scores",
    "borda_scores_from_pairwise",
    "centre_squeeze_line",
    "check_candidate_count",
    "check_candidate_names",
    "compare_rules",
    "condorcet_loser",
    "condorcet_winner",
    "copeland",
    "explain",
    "find_single_peaked_axis",
    "group_rankings",
    "irv",
    "irv_rounds",
    "irv_ties",
    "irv_transfers",
    "is_complete",
    "is_single_peaked",
    "margin_summary",
    "median_peak",
    "minimax",
    "normalise_rankings",
    "pairwise_ballots",
    "pairwise_matrix",
    "ranked_pairs",
    "render_text",
    "render_view",
    "result_margins",
    "rule_needs_rankings",
    "schulze",
    "single_peaked_report",
    "smith_set",
    "strongest_paths",
    "tally",
    "tie_order",
    "tie_report",
    "validate_pairwise",
    "validate_ranking",
    "winner_agreement",
]
