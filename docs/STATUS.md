# Where MediVote 2 stands

This page is for the person who decides what to do with this code.  It uses
plain words.  The details are in the documents linked at the end.

**MediVote 2 must not be used for a real election as it stands.**  Nobody
outside the project has reviewed it.

## What is here

MediVote 2 is a voting system in which a fixed group of computers
(validators) keeps one shared record (a chain), and a whole election with
ranked ballots runs on that record: creating it, making the election key,
listing the voters, voting, opening the ballots and counting them.  Every
step can be checked again later from the record alone.

* **Chain:** blocks, transactions, a state and a block store
  (`medivote/chain/`).
* **Consensus:** a block is final when validators holding more than two
  thirds of the voting power have signed it (`medivote/chain/consensus/`).
* **Elections on the chain:** eleven kinds of transaction and the rules for
  each (`medivote/election/`, [`TRANSACTIONS.md`](TRANSACTIONS.md)).
* **Two ballot modes:** `encrypted_ranking` and `pairwise` (below).
* **Counting rules:** seven, in whole numbers only (`medivote/tally/`).
* **Node:** talks to other nodes over encrypted links and answers questions
  over HTTP (`medivote/node/`).
* **Commands:** `medivote` with the groups `keys`, `genesis`, `node`,
  `election`, `tally`, `audit`, `store` and `backup` (`medivote/cli/`).
* **Auditor:** checks an election again from the public record
  (`medivote/audit/`, `medivote audit export`, `medivote audit verify`).
* **Website:** makes the ballot on the voter's own device, and lets
  administrators and registrars do their part.  Trustees can do theirs on the
  same screens, served by their own computer ([`WEBSITE.md`](WEBSITE.md)).
* **Backups:** encrypted, signed copies of a node, and a restore that checks
  the chain again (`medivote/backup/`).

## What "tested" means here

* The tests were written by the same hands that wrote the code.  They show
  that the code does what its authors meant, not that what they meant is
  safe.
* In several rounds, other workers of the same project reviewed code they
  had not written and added tests (`tests/unit/test_review_*.py`).  That is
  not an outside audit, and there has been none.
* No real network: nodes have only talked to each other on one machine
  (`tests/integration/test_election_over_nodes.py`).
* No real browser: the website's code runs in tests under Node with a
  stand-in for the browser's document (`web/tests/page_dom.mjs`).
* The arithmetic is plain Python (and plain JavaScript on the page).  It is
  not constant time: how long it takes depends on secret numbers, and
  someone who can measure that closely may learn them.

## Decisions made by default, which are yours to change

* **Counting rule.**  Each election names its rule in its definition
  (`tally_rule`); there is no rule an election gets without naming one.
  The code calls `condorcet_irv` the default (`DEFAULT_RULE` in
  `medivote/tally/rules.py`): it elects the candidate who beats every other
  head to head when there is one, which is what the median voter theorem
  points to, and otherwise uses instant runoff.  Plain instant runoff
  (`irv`) is what "ranked choice voting" usually means and can elect
  someone else from the same ballots.  [`TALLY_RULES.md`](TALLY_RULES.md).
* **Ballot mode** (`ballot_mode` in the definition).  `encrypted_ranking`
  works with every rule, but every ranking is published, without a name,
  after the count.  `pairwise` opens only totals when the trustees are
  honest, but allows at most ten candidates, no partial rankings, and not
  `condorcet_irv` or `irv`.
* **Who shares an anonymity group.**  Voters are sorted into groups (rings)
  by a number the trustees make together after the list of voters is closed
  (`medivote/protocol/beacon.py`).  The other choices are no such number
  (the registrar could then steer the groups) or one from outside (one more
  party to trust).
* **A complaint ends the key ceremony.**  Any complaint by a trustee that
  can be judged, right or wrong, fails the election and it must be created
  again (`medivote/election/handlers.py`).  Carrying on without the trustee
  at fault would need more protocol, which is not built.
* **Deadlines are fixed numbers of blocks**, the same for every election:
  43,200 for the ceremony, 43,200 for the ring number and 302,400 for the
  opening (`medivote/election/schema.py`; one day, one day and seven days at
  two seconds a block).  The other choice is to put them in each definition.
* **Replay window.**  A node refuses a transaction it has seen in the last
  128 blocks (`DEFAULT_REPLAY_WINDOW_BLOCKS` in `medivote/chain/app.py`).
  Every node must use the same number.
* **Work per block.**  `max_block_cost` in the genesis file
  (`medivote genesis init --max-block-cost`); left out, it equals
  `max_txs_per_block`.  Lower means slower elections, higher means blocks
  that take longer to check.
* **HTTP only on this machine.**  The node's HTTP interface listens on
  127.0.0.1 unless `rpc.host` in its configuration says otherwise and
  `medivote node run` is given `--rpc-not-loopback`.

## Known limits, most serious first

1. A voter can prove how they voted, so votes can be bought or forced: in
   `encrypted_ranking` mode by showing their key, which points to their
   published ranking (so does their receipt), and in `pairwise` mode with software that keeps the
   random numbers used to encrypt.
2. The registrar alone decides who is on the list of voters, and can add
   keys of its own; nothing in the software checks who a key belongs to.
3. Enough trustees working together (the threshold) can read every ballot in
   both modes, before the election closes and without leaving a trace, and
   can compute the ring number and the tie-break number early; they cannot
   see which member of a ring cast a ballot.
4. One trustee can make an election fail, by a complaint or by silence
   during the ceremony, and too few trustees at the end means no result.
5. A voter is hidden only among the members of their ring (as few as two),
   and whoever controls the voter's device or the page it loads sees and can
   change the vote.
6. The HTTP interface has no TLS and no sign-in, and its only limit per
   caller is a share of the work of checking transactions for each remote
   address.  Nodes do not find each other: a reverse proxy and a fixed list
   of peers are assumed.
7. Transactions are tied to the chain's name (`chain_id`), not to its first
   block, so two chains must never share a name.
8. A validator restored from a backup signs nothing until its operator
   releases it with `medivote backup allow-signing` and a height read from
   the other validators.  A height typed too low can make it sign twice for
   one height, and nothing notices two machines running one validator key.
9. A block carries every count that completes in it, so many elections that
   end together make one slow block; and the largest page of ballots a node
   can serve is bigger than the voting page reads.
10. The old application under `legacy/` is kept for reference only and is
    not safe to run ([`LEGACY_AUDIT.md`](LEGACY_AUDIT.md)).

## Before any real election

It would take at least: an audit by people outside the project; arithmetic
from a reviewed library that runs in constant time; tests in real browsers;
a test over a real network with machines that fail; and a written plan for
running it.  Until then, use it to study and to test.

More: [`THREAT_MODEL.md`](THREAT_MODEL.md) (who can do what),
[`ARCHITECTURE.md`](ARCHITECTURE.md), [`PROTOCOL.md`](PROTOCOL.md),
[`OPERATIONS.md`](OPERATIONS.md), [`AUDIT.md`](AUDIT.md),
[`QUICKSTART.md`](QUICKSTART.md),
[`BROWSER_CHECKLIST.md`](BROWSER_CHECKLIST.md).
