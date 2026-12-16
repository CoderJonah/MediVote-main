# Unfinished work: do not merge as it is

This branch is `claude/zk-ranked-choice-chain` (commit d2bc1e0, the tested state) plus twelve workstreams
that were stopped partway through on 16 December 2026. Nothing here was finished, reviewed or integrated.
It is kept so the work is not lost. The tested branch is `claude/zk-ranked-choice-chain`.

## One test run of this branch as it stands (16 December 2026, Python 3.13, Node 22)

| Check | Result |
|---|---|
| `python3 -m pytest -m "not slow" --ignore-glob='tests/unit/test_node_*'` | 4587 passed, 1 failed, 1 expected failure, 36 slow tests not run |
| `python3 -m pytest -m "not slow" tests/unit/test_node_*.py` | 63 passed |
| `python3 -m mypy medivote --ignore-missing-imports` | no issues in 84 files |
| `node --test web/tests/` | 314 passed, 5 failed, 18 skipped |

Passing tests say only that what was written so far agrees with its own tests. The slow tests were not run.

## What is here, and what is known about its state

| Workstream | Files | Known state |
|---|---|---|
| Elections on the chain | `medivote/election/`, `tests/integration/`, `tests/unit/test_election_*.py` | One failing test: `test_election_decrypt.py::test_batches_across_chunk_boundaries` (pairwise mode). `docs/TRANSACTIONS.md` was not written. |
| Networked node | `medivote/node/`, `tests/unit/test_node_*.py` | Its 63 tests pass. Never run against real elections. Handshake not reviewed. |
| Chain runtime hardening | `medivote/chain/{app,driver,mempool}.py`, `tests/unit/test_review_runtime.py` | The driver now uses the consensus write-ahead log, and the test for the lone-validator stall passes. The rest of its list is in an unknown state. |
| Browser ballots | `web/js/medivote/{election,roll,ballot,pairwise,tx,merkle}.mjs`, `tests/vectors/ballot_v1.json` | Protocol port only. There is no voting page. |
| Review: ballots and roll | `medivote/protocol/{election,pairwise,roll}.py`, `tests/unit/test_review_protocol.py` | Open finding, marked as an expected failure: whoever adds the last key to the roll can steer who shares a ring with whom. Fixing it needs a format change. |
| Review: trustees | `medivote/protocol/{dkg,decryption}.py`, `tests/unit/test_review_trustee.py` | Stopped mid-review. |
| Review: JavaScript | `web/js/medivote/{codec,group,hash}.mjs`, `web/tests/review_*.test.mjs` | Five review tests fail: they describe problems that were found and not yet fixed. |
| Review: recovery | `medivote/chain/consensus/{wal,signguard}.py`, `medivote/backup/chain.py`, `tests/unit/test_review_infra.py` | Stopped mid-review. |
| Command line | `medivote/cli/`, `tests/unit/test_cli_*.py` | Offline commands only (keys, genesis, store, backup, tally). Tests pass. |
| Documentation | `README.md`, `docs/{THREAT_MODEL,PROTOCOL,OPERATIONS}.md`, CI workflow, Makefile | Drafts. Not checked against the code. The CI workflow has never run on GitHub. |
| Independent audit | `medivote/audit/`, `tests/unit/test_audit_*.py` | Not aligned with the on-chain handlers. |
| Result explanations | `medivote/tally/{analysis,report}.py`, `web/js/medivote/tallyview.mjs` | Tests pass. Not wired to anything. |
