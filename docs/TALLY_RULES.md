# MediVote tally rules: exactly what is counted, and how to choose

This document is for whoever has to decide which counting rule an election
uses, and for whoever has to explain a result afterwards.  It states, for
each of the seven rules in `medivote/tally`, exactly which variant is
implemented, how that variant differs from others that go by the same name,
and what follows for the choice.  Every number in a worked example below is
asserted by a test in `tests/unit/test_tally_review.py` or
`tests/unit/test_tally_published.py`; section 7 says how the code was checked
and what was not checked.

Contents: 1 Choosing a rule · 2 What all rules share · 3 Each rule, exactly ·
4 When `condorcet_irv` and `irv` elect different candidates · 5 Ties and the
seed · 6 Where the seed should come from · 7 How this was checked · Sources


## 1. Choosing a rule

| Rule | Needs | Elects a candidate who beats every other head to head, when there is one | Can elect a candidate outside the Smith set | Can elect a candidate who loses to every other head to head |
|---|---|---|---|---|
| `condorcet_irv` (default) | rankings | always | yes, but only when there is no head-to-head winner and at least five candidates (or an exact pairwise tie) | no |
| `irv` | rankings | not always | yes | no |
| `ranked_pairs` | pairwise matrix | always | no | no |
| `schulze` | pairwise matrix | always | no | no |
| `minimax` | pairwise matrix | always | yes | **yes** |
| `copeland` | pairwise matrix | always | no | no |
| `borda` | pairwise matrix | not always | yes | with complete ballots no; with truncated ballots **yes** |

("Beats head to head", "Smith set": section 2.  "Needs rankings" means the
rule cannot be used in the `pairwise` ballot mode, where individual ballots
are never opened.)

What that means in practice:

* **If a law or a charter says "ranked choice voting" or "instant runoff",
  use `irv`.**  It is the count those texts describe, with the differences
  from typical statutes listed in 3.1 (chiefly: ties are broken by a
  published seed, not by drawing lots).
* **If the aim is that a candidate whom a majority prefers to each rival
  always wins, use a Condorcet rule**: `condorcet_irv`, `ranked_pairs` or
  `schulze`.  They differ only when no such candidate exists (a cycle, or
  exact pairwise ties).
  `condorcet_irv` is the easiest to explain ("the head-to-head winner; if
  there is none, the instant runoff") but in a cycle it can elect someone
  outside the Smith set (3.2).  `ranked_pairs` and `schulze` cannot; they
  also work from the pairwise matrix alone, so they are available in the
  `pairwise` ballot mode.
* `minimax`, `copeland` and `borda` are offered for completeness and for
  bodies that already use them.  Know their weak points first: minimax can
  elect a candidate who loses every head-to-head contest (3.5); Copeland
  ties far more often than the others and then the seed decides (3.6); the
  Borda count can pass over a candidate ranked first by a majority, and
  with truncated ballots rewards naming only one's favourite (3.7).
* **`condorcet_irv` and `irv` can elect different candidates from the same
  ballots.**  Section 4 says exactly when and works an example.  Every
  result reports both winners and whether they agree, whatever rule decides.


## 2. What all rules share

**Ballots.**  A ballot is a ranking of some or all candidates, most
preferred first, without equal ranks.  It may be *truncated*.  A blank ballot
is counted as a ballot but prefers nobody.  In the `pairwise` ballot mode
every ballot is a complete ranking; truncated ballots exist only in the
`encrypted_ranking` mode.  Almost every difference between variants below
arises only with truncated ballots or exact ties.

**Unranked candidates.**  A candidate a ballot leaves out is counted as
*below every candidate the ballot lists*, and tied with the others it leaves
out.  The main alternative reads an unlisted candidate as "no opinion" and
counts the ballot only for pairs it lists both of.  The choice is part of the
rule.  Example (Wikipedia, "Minimax Condorcet method", "Example without
Condorcet winner"; 102 ballots, of which 33 leave candidates out): read as
"no opinion", as the article does, there is no head-to-head winner and
minimax elects A; read as "below", as here, C beats A 57-45, B 53-49 and
D 69-33 and every Condorcet rule elects C.  (Twenty of those ballots also
rank two candidates equal, which a MediVote ballot cannot do; the test
computes the matrix for them directly.)

**The pairwise matrix.**  `m[i][j]` is the number of ballots that prefer
`i` to `j`.  `i` *beats* `j` when `m[i][j] > m[j][i]`; equal counts are a
pairwise tie and nobody's victory.  A *Condorcet winner* beats every other
candidate (strictly).  A *Condorcet loser* is beaten by every other.  The
*Smith set* is the smallest set of candidates each of whom beats every
candidate outside it; it is the Condorcet winner alone when there is one.

**Ties.**  Every exact tie the ballots cannot resolve is decided by one
fixed order of the candidates derived from the election's tie-break seed
(section 5).  A result says whether that happened.

**No preferences.**  If no ballot prefers anyone to anyone, there is no
winner; a winner is never drawn from the seed alone.


## 3. Each rule, exactly

### 3.1 `irv`: instant runoff

The count: each ballot counts for the highest candidate on it who is still
standing; a candidate with **more than half of the ballots that still count**
wins; otherwise the candidate with the fewest votes is eliminated and the
ballots are counted again.

| Question | Here | Common alternatives |
|---|---|---|
| How many are eliminated per round? | Exactly one, including candidates with no votes. | Batch elimination.  Removing together only candidates who could not catch up even with each other's votes never changes the winner; removing all candidates tied for last place at once can. |
| Majority of what? | Of the *continuing* ballots in that round. | Of all ballots cast (then there may be no majority winner at all). |
| When does the count stop? | At the first majority, even with three or more candidates left. | Count on to the last two.  Same winner; only the reported last round differs. |
| Tie for fewest votes? | The tied candidate with the fewest votes in the previous round goes, then the round before, back to round 1; if still tied, the one *last* in the tie-break order. | By lot (Alaska AS 15.15.350, Maine Title 21-A §723-A); by first-round votes; all tied candidates together. |
| Exhausted ballots? | A ballot with no candidate left stops counting.  It is never invalid. | Rules for overvotes and skipped rankings: they cannot occur here, a ranking being a list of distinct candidates. |

Two consequences worth seeing with real numbers:

* *The winner need not have half of all ballots.*  Burlington 2009, as the
  three-candidate profile of 8833 ballots: Kiss wins the last round 4314 to
  4064 with 455 ballots exhausted: 51.5% of the 8378 continuing ballots,
  48.8% of the 8833 cast.
* *One at a time matters in a tie.*  4 A, 3 B>C, 3 C>B: B and C tie for last.
  One of them is eliminated (the seed says which), the other inherits those
  votes and beats A 6-4.  Eliminating both at once would elect A.

Properties shown by tests on published examples: instant runoff does not
always elect the Condorcet winner (section 4); it is not monotone (Alaska
2022: had 6000 Palin-only voters ranked Peltola first, Peltola would have
lost to Begich 85451 to 87859); two groups that each elect A can together
elect B (Wikipedia, "Consistency criterion").  It never elects a Condorcet
loser.

### 3.2 `condorcet_irv`: the Condorcet winner, otherwise instant runoff

If one candidate beats every other head to head, that candidate wins, and no
seed can change it.  Otherwise the result is the `irv` count above, exactly.
The reported ranking is the instant-runoff order of finish with the
Condorcet winner, if any, moved to the front.

The fallback is plain instant runoff over **all** candidates.  It is not
"Smith//IRV" (instant runoff among the Smith set only), not Tideman's
alternative method, not Benham's method, and not Black's rule (Condorcet,
otherwise Borda).  The difference shows only in a cycle, but there it is
real: 21 voters, five candidates,

    7  D > A > B > C > E        3  C > A > B > D > E
    8  E > B > C > A > D        2  A > B > C > E > D
                                1  B > C > A > D > E

A beats B 12-9, B beats C 18-3, C beats A 12-9, and each of A, B, C beats
D 14-7 and E 13-8: the Smith set is {A, B, C}.  Instant runoff: first choices
A 2, B 1, C 3, D 7, E 8; B, A and then C (with 6) are eliminated and D beats
E 11-10.  **`condorcet_irv` elects D**, whom two voters in three rank below
A, below B and below C.  `ranked_pairs`, `schulze` and `copeland` cannot do
this.  It needs no Condorcet winner and at least five candidates (or an
exact pairwise tie): in 7500 random small profiles it happened twice.  A
body that wants the cycle case handled inside the Smith set should choose
`ranked_pairs` or `schulze`.

`condorcet_irv` never elects a Condorcet loser.

### 3.3 `ranked_pairs` (Tideman)

List every victory, strongest first; go down the list and lock each one in
unless the victories already locked lead from its loser back to its winner;
the locked victories order the candidates.

* **Strength is winning votes** (`m[i][j]` of the winning side), not the
  margin.  With complete ballots the two orders are the same.  With
  truncated ballots they can differ: 3 B, 2 A>C>B, 2 C>B, 1 A>C, 1 B>A>C
  gives B over A 6-3, C over B 5-4, A over C 4-2.  By winning votes
  (6, 5, 4) the victory of A over C gives way and **C wins**; by margin
  (3, 1, 2) the victory of C over B gives way and B would win.
* **Pairwise ties** are not victories and are never locked.
* **Victories with equal winning votes** are locked together if they do not
  contradict one another.  If they do, they are taken in the order of the
  tie-break order of the candidates: the victory whose *winner* comes
  earliest first; among victories of the same winner, the one whose *loser*
  comes latest first.  One fixed order of the candidates thus breaks every
  tie, in the manner of the "tie-breaking ranking of candidates" that the
  literature attributes to Zavist and Tideman (see section 7 for the limit
  of that statement).
* The losing side does not refine the order: 4-2 and 4-3 are equally strong
  here.  "Maximize Affirmed Majorities" would take 4-2 first.  That finer
  rule can never change a winner this rule determines without the seed; it
  only settles some cases this rule gives to the seed.  Example: 3 A>B,
  2 B>C>A, 1 C>A>B, 1 C (B over C 5-2, A over B 4-2, C over A 4-3): here the
  seed decides between A and B; the finer rule, and margins, elect A.
* If the locked victories leave candidates unordered (they tie pairwise),
  the earlier in the tie-break order is ranked higher.

It is not the "parallel universes" variant (every candidate who wins under
some order of the tied victories is a joint winner), and ties are not broken
by a random ballot.

Ranked pairs always elects a Condorcet winner and always elects from the
Smith set.  Published examples in the tests show that it can still violate
participation (four more voters who rank A first make A lose) and
consistency.

### 3.4 `schulze`

`p[i][j]` is the strength of the strongest path of victories from `i` to
`j`, a path being as strong as its weakest victory.  `i` is ranked above `j`
when `p[i][j] > p[j][i]`.

* **Strength is winning votes**, as in 3.3, with the same example of how
  margins would differ (C here, B by margins).
* **Which ordering of victories.**  Plain winning votes: victories with
  equal winning votes are equally strong.  Schulze's own definition of
  "winning votes" breaks such ties by the smaller losing side, and his paper
  also defines the method for margins, ratios and losing votes; none of
  those is implemented.  As in 3.3, the finer ordering can only settle
  cases that here go to the seed, and only arises with truncated ballots.
* **Ties.**  Candidates no one is ranked above are the "potential winners"
  (reported).  If there are several, the one earliest in the tie-break order
  wins, and the full ranking is completed the same way.  Schulze's own
  tie-breaking procedure (drawing ballots at random) is not used.

Schulze always elects a Condorcet winner and always elects from the Smith
set.

### 3.5 `minimax`

Each candidate's score is the size of their worst defeat; the smallest score
wins.

* **The worst defeat is measured in winning votes**, and a candidate nobody
  beats scores 0.  The two other published forms are the worst *margin* and
  the largest *pairwise opposition* (the most votes against in any contest,
  lost or not).  With complete ballots all three rank the candidates
  identically.  With truncated ballots they can elect three different
  candidates: 9 A, 6 B>C>A, 5 C, 1 B>A>C gives A over B 9-7, B over C 7-5,
  C over A 11-10, so by winning votes the scores are A 11, B 9, C 7
  (**C wins**), by margin A 1, B 2, C 2 (A), by opposition A 11, B 9, C 10
  (B).  The opposition form does not always elect a Condorcet winner.
* **Ties.**  Equal scores are ordered by the tie-break order.

Minimax always elects a Condorcet winner, but in a cycle it looks only at
each candidate's single worst result.  It can elect a candidate outside the
Smith set, and even a Condorcet loser: with 1 A>B>C>L, 1 A>B>L>C, 3 B>C>A>L,
1 C>L>A>B, 1 L>A>B>C, 2 L>C>A>B, the candidates A, B and C beat one another
6-3 in a circle and L loses to each of them only 4-5, so **L wins**
(Wikipedia, "Condorcet loser criterion").

### 3.6 `copeland`

Score: the number of candidates beaten minus the number lost to.  The
highest score wins.

* This is the same order as the usual "one point per victory, half a point
  per tie" (the usual score is half of this one plus a constant).
  Counting a tie as a full point, or as nothing, is a different rule: with
  2 D>A>B>C>E, 1 B>C>E>D>A, 1 A>B>E>C>D the won-tied-lost records are
  A 3-0-1, B 2-1-1, C 1-1-2, D 1-3-0, E 0-1-3; here **A wins** (2 against
  1 for B and D); with a full point per tie D, the only unbeaten candidate,
  would.
* **Ties** between equal scores go to the tie-break order.  No second score
  (Borda, for instance) is consulted.  Copeland scores take few distinct
  values, so this happens often: three candidates who beat one another in
  a circle always tie.

Copeland always elects a Condorcet winner and always elects from the Smith
set.

### 3.7 `borda`

On each ballot the first candidate gets `n-1` points, the second `n-2`, and
so on.  **A candidate the ballot leaves out gets 0**, and the listed ones
score as if the ballot were complete.  From a pairwise matrix the score is
the row sum, which is the same number: so an election counted from opened
ballots and one counted from pairwise totals agree.

For truncated ballots the alternatives are, for a ballot listing `r` of `n`
candidates:

| Convention | Listed candidates get | Unlisted get |
|---|---|---|
| this package | `n-1, n-2, ...` | 0 |
| modified Borda count | `r, r-1, ..., 1` | 0 |
| averaging ("tournament style") | `n-1, n-2, ...` | an equal share of the points not handed out |
| counting from 1 instead of 0 | `n, n-1, ...` | 1 |

They agree on complete ballots.  On truncated ballots they can elect three
different candidates: 5 A, 4 B>D>A, 3 D, 1 C>B>D gives A 19, B 14, C 3, D 18
here (**A wins**), A 9, B 14, C 3, D 12 under the modified count (B), and
A 22, B 22, C 11, D 23 with averaging (D).  Counting from 1 gives every
candidate one more point per ballot and so the same order as this package.
The modified count cannot be computed from the pairwise matrix at all (with
three candidates the ballots A>B and A>B>C give the same matrix and different
points), so it could not be offered in the `pairwise` ballot mode.  Other
weights (Dowdall's 1, 1/2, 1/3, ...) are different rules and are not offered.

What to know before choosing Borda:

* It can pass over a majority's first choice (Lippman, Example 8: Seattle is
  ranked first by 51 of 100 voters, Tacoma wins) and a Condorcet winner.
* With this convention, **naming only your favourite hurts everyone else**:
  5 C>A, 3 A.  C is the first choice of five voters out of eight, but the
  three A voters, by listing nobody else, give C nothing: A 11, C 10.
* With complete ballots the Borda count never elects a Condorcet loser.
  With truncated ballots it can: 5 C, 3 A>B>C, 3 B>A>C.  C loses to A and to
  B 5-6 and wins with 10 points against 9 and 9.  (Averaging is immune to
  this; the modified count is not.)


## 4. When `condorcet_irv` and `irv` elect different candidates

**Plainly:** they differ exactly when (1) some candidate beats every other
candidate head to head, and (2) instant runoff eliminates that candidate.
`condorcet_irv` then elects that candidate and `irv` elects someone whom
more voters rank below that candidate than above.  In every other case,
including every case without a head-to-head winner, the two rules are the
same count and give the same result.

Instant runoff eliminates whoever has the fewest *first* choices among the
candidates still standing.  A candidate can be nearly everyone's first or
second choice, and beat each rival head to head, and still have the fewest
first choices: typically a candidate placed between two others, who each
take the first choices on their own side.  This is called the **centre
squeeze**.  With three candidates (and no exact ties) the two rules differ
precisely when the head-to-head winner has the fewest first choices.

**Worked example** (Lippman, city-council example; 854 voters; think of the
candidates on a line Elle - Don - Key):

    342  Elle > Don > Key
    214  Don > Key > Elle
    298  Key > Don > Elle

Head to head: Don beats Elle 512-342 and beats Key 556-298, so Don is the
Condorcet winner.  Instant runoff: first choices Elle 342, Key 298, Don 214;
Don is eliminated, his 214 ballots go to Key, and Key beats Elle 512-342.

* `irv` elects **Key**.
* `condorcet_irv` elects **Don**, whom 556 of the 854 voters prefer to Key.

The same thing in two real elections, both encoded in the tests:

| Election | First choices | Instant runoff | Head to head |
|---|---|---|---|
| Burlington mayor, 2009 (8833 ballots ranking any of the three) | Wright 3297, Kiss 2982, Montroll 2554 | Montroll eliminated; Kiss beats Wright 4314-4064 | Montroll beats Kiss 4067-3477 and Wright 4597-3668 |
| Alaska, US House special, 2022 | Peltola 75799, Palin 58973, Begich 53810 | Begich eliminated; Peltola beats Palin 91266-86026 | Begich beats Peltola 87859-79451 and Palin 101217-63618 |

A result always carries `condorcet_winner`, `irv_winner` and
`winners_agree`, so a disagreement is visible whichever rule decides.

### How this relates to the median voter theorem

**What the theorem says** (Duncan Black, 1948).  Suppose the candidates can
be placed on a line so that every voter's ranking is *single-peaked*: each
voter has a favourite and likes candidates less the further they are from
it, on either side.  Sort the voters by where their favourite lies.  If the
number of voters is odd, the favourite of the middle voter, the median
voter, beats every other candidate head to head.  (Take any candidate to
its left: the median voter and every voter to the right, a majority, prefer
the median voter's favourite.  The same on the other side.)  So under these
assumptions a Condorcet winner exists, there are no cycles, and it is the
median voter's favourite.

In the example above the ballots are single-peaked on the line Elle - Don -
Key.  Sorted along it, voters 1 to 342 favour Elle, 343 to 556 Don and 557 to
854 Key; the number of voters is even, but both middle voters (427 and 428)
favour Don, and Don is the Condorcet winner.  `condorcet_irv` elects him;
`irv` does not.  That is the relation: **on single-peaked ballots (and an
odd number of voters) every Condorcet rule elects the median voter's
favourite, and instant runoff sometimes does not.**

**What the theorem does not say.**

* *Nothing without a single line.*  If opinions range over two or more
  independent issues, or some voters' rankings fit no common line, there may
  be no Condorcet winner at all (a cycle).  The theorem does not say real
  electorates are single-peaked; it says what follows if they are.  All the
  Condorcet rules here are defined for cycles too, and it is only there
  (and in exact ties) that they differ from one another.
* *It needs an odd number of voters to be strict.*  With an even number, the
  two middle voters may have different favourites.  Those two candidates
  then tie each other exactly and neither loses to anyone, but nobody need
  beat everyone: there may be no Condorcet winner, and the tie-break decides.
  The smallest case: one voter A>B>C and one voter C>B>A, where every pair
  ties.  (Reference pages often state the theorem without this condition.)
* *It is about the candidates on the ballot.*  "The median voter's
  favourite" is the favourite among the candidates actually standing, not a
  moderate in any absolute sense.  The claim that candidates therefore move
  towards the centre (Hotelling, Downs) is a separate one, with further
  assumptions.
* *It is not about any particular counting rule.*  It says a Condorcet
  winner exists and who it is.  Rules that always elect a Condorcet winner
  inherit the conclusion.  Instant runoff, plurality, two-round runoff and
  the Borda count do not.  For instant runoff see the example above.  For
  Borda: 11 voters stand at 0, 1, ..., 10 on a line and four candidates at
  5.25, 6.25, 8.25 and 10.25, each voter ranking the candidates by distance.
  The candidate at 5.25 is the favourite of the median voter, indeed of six
  of the eleven voters, and beats the others 6-5, 7-4 and 8-3; the Borda
  count elects the candidate at 6.25, with 22 points to 21.
* *It assumes complete, sincere rankings.*  The package defines
  single-peakedness for complete ballots only.  And the theorem is about
  preferences, not about ballots cast: no ranked rule, Condorcet or
  otherwise, removes every incentive to vote strategically.
* *It does not say the Condorcet winner is the best candidate.*  It is the
  candidate a majority prefers to each alternative; how strongly anyone
  prefers anything is not counted.

`medivote.tally.find_single_peaked_axis`, `is_single_peaked` and
`median_peak` let an auditor check whether a set of opened ballots is
single-peaked and who the median voter's favourite is.


## 5. Ties and the seed

`tie_order(n, tie_seed)` sorts the candidates by the project's tagged
SHA-256 hash of the seed and the candidate's index (four bytes, big-endian)
under the tag `medivote/tally/tie`.  The candidate earlier in that order
gets the better outcome of any exact tie.  It is used:

| Rule | Where the order can decide |
|---|---|
| `irv`, `condorcet_irv` | Which of several candidates with equally few votes (now and in every earlier round) is eliminated: the last in the order.  The order of finish among equal losers. |
| `ranked_pairs` | The order of locking equally strong victories that contradict one another; the place of candidates the locked victories leave unordered. |
| `schulze` | Which potential winner wins; the place of candidates the path comparison leaves unordered. |
| `minimax`, `copeland`, `borda` | The order of candidates with equal scores. |

Every result carries two flags.  `tie_broken` is true when the order decided
anything in the outcome, even the place of two candidates nobody voted for.
`details["winner_tie_broken"]` is true when the order may have decided *who
won*; when it is false the winner is the same for every seed (tested against
every possible order, not just some seeds).  It is exact for Schulze,
minimax, Copeland and Borda and may be raised without need for instant
runoff (also as the fallback of `condorcet_irv`) and ranked pairs.

One order per election is used for all its ties.  That is different from
drawing lots separately for each tie, as statutes usually prescribe; it has
the advantage that anybody can recompute the result from the ballots and
the seed.

**An empty seed is refused.**  With `tie_seed=b""`, which is also the
default of every function, the order is a public constant: 0, 1, 2, 3, 4 for
up to five candidates.  A caller that forgot the seed would silently give
every tie to the candidates listed first.  So every function that takes a
seed raises `TallyError` for an empty one unless called with
`allow_unseeded=True`, and does so before counting, whether or not a tie
occurs.  The package cannot judge a seed otherwise: a short or guessable
seed is accepted.


## 6. Where the seed should come from

The order is only as fair as the seed.  Whoever can choose the seed, or try
several and keep one, chooses the winner of every exact tie.  Whoever knows
it in advance knows which candidates a tie favours, which matters to anyone
who can still arrange the candidate list.  So the seed should be

1. **not controlled by any single party**: not the administrator, not a
   block proposer, not one trustee;
2. **fixed before the ballots are opened**, so that nobody who has seen the
   ballots or the totals can still influence it;
3. **not known to anyone before the candidate list and the ballot box are
   closed**;
4. **unique and publicly verifiable**: every node must derive the same
   value, and there must be exactly one valid value, not a choice among
   several.

How common sources fare:

| Source | Verdict |
|---|---|
| Nothing, a constant, or the election identifier | Known in advance: whoever numbers the candidates decides the ties.  An administrator can also vary the election definition until the order suits. |
| Hash of the closing block, or of any later block | The proposer of that block can try variations until the order suits: about `n` tries to put a chosen candidate first.  On a permissioned chain the proposer is a known party.  Fails 1. |
| Commit and reveal by the trustees | Better: nobody controls the result alone.  But the last trustee to reveal has seen the others' values and can refuse to reveal, which forces either a stalled election or a second seed.  Fails 4 unless refusal is made impossible or pointless. |
| An external randomness beacon, round fixed in the election definition | Meets 1 to 3 if the beacon is honest, but adds a party outside the election that must be trusted and reached. |
| **A value only the trustees together can compute, fixed by their key** | Recommended; see below. |

**Recommendation.**  The trustees already hold shares of one secret `x` (the
election decryption key), fixed by the key ceremony before voting starts.
Let `H` be a group element derived by hashing the election identifier to the
curve (`medivote.crypto.group.hash_to_point`, so that nobody knows its
discrete logarithm), and define

    tie_seed = tagged hash of (election identifier, encoding of x·H)

At tally time each trustee publishes its share of `x·H` with the same proof
of correctness it gives for a decryption share
(`medivote.crypto.threshold.partial_decrypt`, `verify_partial`,
`combine_partials`): it is the threshold decryption of one fixed public
value.  This seed is unique (any qualifying set of trustees yields the same
point), fixed when the key ceremony ends (before any ballot exists), unknown
to fewer trustees than the threshold until they release it, and cannot be
steered or withheld by fewer trustees than could already block the tally.
Its trust assumption is the one the election already makes for ballot
secrecy: a threshold of trustees acting together could learn it early.

`H` must be hashed to the curve under a tag used for nothing else.  If it
were a known multiple of the generator, `x·H` would be that multiple of the
public key and anybody could compute the seed in advance.

Two conditions, whatever the source: the candidate list and numbering must
be final before anyone can know the seed; and the election definition must
state how the seed is derived, so that it is not a choice made at tally
time.  A seed of 32 bytes is ample.

This review covers `medivote/tally` only.  At the time of writing nothing
outside the package calls `tally()`, so there is no seed derivation in the
protocol to check yet; the recommendation above is a design proposal built
on functions that exist.  It is not implemented, and it should be reviewed
by whoever owns the protocol and the cryptography before it is.


## 7. How this was checked

**Published worked examples** (`tests/unit/test_tally_published.py`).  For
every rule at least two independently published examples with full ballots
and stated results were re-counted, and every intermediate number the source
prints is asserted: round-by-round counts for instant runoff, the sorted and
locked pairs for ranked pairs, the pairwise and path-strength matrices for
Schulze, the scores for minimax, Copeland and Borda.  The package agreed
with every one of them; nothing had to be corrected.  Where a source uses another convention (equal
ranks, "no opinion", a different Borda scale) the test states the relation.

**An independent reference implementation**
(`tests/unit/test_tally_review.py`).  Every rule was written a second time,
from its definition and by brute force: instant runoff recounting all
ballots each round, ranked pairs trying every order of equal victories,
Schulze paths by reachability at each strength, the Smith set by trying all
subsets.  It imports nothing from the package.  It was compared with the
package on 7500 random profiles of 2 to 6 candidates (1500 in the default
test run and 6000 in the slow one), one third each with complete ballots,
with truncated ballots, and built to contain exact ties.

Two honest implementations may break exact ties differently, so the
comparison is made at two levels.

* *Under any tie-break.*  The reference computes every candidate who could
  win under some resolution of the ties.  If that is one candidate, the
  package must elect them for every seed tried.  If it is several, the
  package's winner must be one of them; these profiles are **excluded from
  the exact comparison of winners**, because there the winner legitimately
  depends on the tie-breaking scheme.  Nothing else is excluded.

  | Profiles excluded for this reason | `irv` | `condorcet_irv` | `ranked_pairs` | `schulze` | `minimax` | `copeland` | `borda` |
  |---|---|---|---|---|---|---|---|
  | of the 1500 (default run) | 556 | 494 | 445 | 441 | 440 | 373 | 293 |
  | of the 6000 (slow run) | 2343 | 2093 | 1920 | 1906 | 1909 | 1480 | 1243 |

  The share is large because the profiles are small (1 to 31 ballots, or a
  few ballots repeated in equal blocks) and a third of them are built to
  tie.  In the default run 11 further profiles, and in the slow run 57,
  contain no preference at all; there both implementations must report no
  winner.  Pairwise matrix, Condorcet winner and Smith set involve no
  tie-break and are compared exactly on every profile.

* *Under the documented tie-break.*  The reference applies the tie rules
  written in the package's docstrings, with the order computed directly
  with `hashlib`.  Then winner, full ranking, both flags, every round of the
  instant runoff, the set of locked pairs, the path strengths and all scores
  must be identical on **every** profile.  **No profile is excluded.**

No disagreement was found at either level.

**Flags against every order.**  For profiles of up to four candidates the
package's counting functions were run with all `n!` tie-break orders: when
a flag says the seed did not matter, the outcome is indeed the same for all
of them.

**Determinism.**  Results are byte-for-byte the same when the ballots are
supplied in a different order or container, and when the same tallies are
run in fresh interpreters with different `PYTHONHASHSEED` values.

**Not checked.**  Statements above that a rule "never" does something rest
on a short argument plus the random profiles, not on a formal proof.
Properties quoted from the literature without a test here (for example
independence of clones) are not claimed.  Profiles with more than six
candidates were not compared with the reference (the brute force is too
slow); the package's other tests reach 64 candidates only in simple
cases.  The ordering
of equal victories in ranked pairs is described above as it is implemented;
it was not compared with Tideman's and Zavist's original paper, which was
not available.  The two statutes are cited only to show how laws word the
rounds, exhausted ballots and ties; they were read in online copies whose
currency was not verified, and nothing here is a statement of what any law
requires.  Sources were read through web pages; every figure taken from
them was recomputed from the ballots before being used.


## Sources

Read in December 2026 for this review.

* Wikipedia: "Instant-runoff voting"; "Borda count"; "Ranked pairs";
  "Schulze method"; "Minimax Condorcet method"; "Copeland's method"; "Smith
  set"; "Smith criterion"; "Condorcet loser criterion"; "Participation
  criterion"; "Consistency criterion"; "Later-no-harm criterion"; "Median
  voter theorem"; "2009 Burlington mayoral election".
* Electowiki: "Tennessee example"; "Ranked Pairs"; "Maximize Affirmed
  Majorities"; "Smith set"; "Center squeeze".
* Markus Schulze, "The Schulze Method of Voting", arXiv 1804.02973
  (Examples 1 to 6; the definition of the orderings of pairwise victories).
* David Lippman, "Math in Society", chapter "Voting Theory" (Examples 4 to
  11 and exercises).
* Stanford Encyclopedia of Philosophy, "Voting Methods".
* Adam Graham-Squire and David McCune, "A Mathematical Analysis of the 2022
  Alaska Special Election for US House", arXiv 2209.04764 (Table 1).
* rangevoting.org, "Burlington Vermont 2009 IRV mayor election".
* Alaska Statutes 15.15.350; Maine Revised Statutes Title 21-A §723-A (how
  ranked-choice rounds, exhausted ballots and ties are defined in law).
