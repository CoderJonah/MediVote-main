# MediVote 2

MediVote 2 is a permissioned voting chain: a fixed set of validators orders
transactions and signs blocks, and the design puts a ranked-choice election
on that chain.  A voter signs a ballot with a ring signature, which shows
that one of a group of registered keys signed without showing which, and
encrypts the ranking to a key that only a threshold of trustees can use
together.  Every signature and proof is meant to be checkable by anyone from
the public record.

**Warning.  This code has had no outside security audit.  It is unfinished.
It must not be used for a real election.**

## Status

*This section describes the repository as it was when this file was written.
Other parts are being built at the same time and are not described here as
existing.*

In the repository and tested (see "Run the tests" for the numbers):

| Part | Where |
|---|---|
| Canonical JSON and tagged hashes | `medivote/codec.py` |
| secp256k1 group in pure Python, Schnorr and Chaum-Pedersen proofs, exponential ElGamal, set-membership proofs, linkable ring signatures, sealed boxes, threshold key generation, Ed25519 role signatures, Merkle trees, password-encrypted key files | `medivote/crypto/` |
| Seven counting rules, integers only | `medivote/tally/` |
| Election definition, voter roll and ring assignment, both ballot formats, trustees' key ceremony, decryption batches, voter key file.  These are library functions: nothing on the chain calls them | `medivote/protocol/` |
| Transactions, blocks, genesis document, state with a Merkle root, block store, mempool, a framework for transaction handlers with no election handlers registered, a Tendermint-style consensus core tested in a simulator in one process, sign guard, write-ahead log, one-node driver | `medivote/chain/` |
| Encrypted and signed backup archives, replication to local directories, restore that re-verifies the chain, splitting of the backup key | `medivote/backup/` |
| JavaScript port of the codec, hashes, group, proofs, ElGamal, set-membership proofs, ring signatures and sealed boxes.  It has no ballot, roll or key-ceremony code | `web/js/medivote/` |

Not in the repository when this was written, and being built:

* transaction handlers that run an election on the chain (`medivote/election/`);
* a node process with networking and HTTP (`medivote/node/`);
* a command line (`medivote/cli/`).  `pyproject.toml` already declares a
  `medivote` command that points at `medivote.cli:main`; in this tree that
  module does not exist, so the command fails;
* an auditor that re-checks an election from the public record
  (`medivote/audit/`);
* a voting page for the browser.

So there is no working voting system here yet: the parts exist and are
tested separately, and nothing joins them.

Known limits of what is built (the full list is in
[`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md), section 8):

* The elliptic-curve arithmetic, in Python and in JavaScript, is not
  constant time.
* A voter is anonymous among the members of one ring, not among all voters,
  and whoever registers the last key, or the registrar, can influence who
  shares a ring with whom.
* A threshold of trustees who collude can read individual ballots in both
  ballot modes.
* The tie-break seed that the counting rules need has no implemented source.
* The version is `2.0.0.dev0`.  Formats may still change.

## Run the tests

Run these from the repository root.

```sh
python3 -m pytest -m "not slow"
python3 -m mypy medivote --ignore-missing-imports
node --test web/tests/
```

What they printed here, on Python 3.13.18 with `cryptography` 50.0.1,
pytest 9.1.1 and mypy 2.3.1, and Node v22.23.5:

| Command | Result |
|---|---|
| `python3 -m pytest -m "not slow"` | `3855 passed, 24 deselected, 1 xfailed in 120.09s (0:02:00)` |
| `python3 -m mypy medivote --ignore-missing-imports` | `Success: no issues found in 58 source files` |
| `node --test web/tests/` | `tests 217`, `pass 214`, `fail 0`, `skipped 3`, in about 15 seconds |

A second run, through `make check`, gave the same counts; its Python tests
took 234.93s.

Things to know about these numbers:

* The one expected failure (`xfailed`) is
  `test_a_lone_validator_recovers_after_dying_between_its_precommit_and_the_store`
  in `tests/unit/test_chain_driver.py`.  It records a known bug: a chain
  with a single validator can stall for good if the process dies between
  its precommit and the write to the block store.
* The 24 deselected tests are marked slow.  `python3 -m pytest -m slow` runs
  them.  That command was **not** run when this file was written; only the
  selection was checked (`--collect-only` lists 24 tests).
* Three JavaScript tests are skipped unless the environment variable
  `MEDIVOTE_SLOW=1` is set.  That variant was not run either.
* `tests/interop/` starts `node` to compare the JavaScript code with the
  Python code.  Those tests are skipped when `node` is not on the `PATH`, so
  a green Python run on a machine without Node has not checked that the two
  agree.
* Only Python 3.13 has run these tests.  `pyproject.toml` says 3.11 or
  newer; 3.11 and 3.12 are untested.
* You need `cryptography`, `pytest` and `mypy` installed for Python, and
  Node 22.  The JavaScript uses no packages.

The same commands through `make`: `make test`, `make typecheck`,
`make test-js`, or `make check` for all three.  `make test-slow` runs the
slow Python tests.

The workflow in `.github/workflows/ci.yml` is written to run the same three
commands on Python 3.11, 3.12 and 3.13 and on Node 22, and the slow Python
tests once.  **It has never run on GitHub.**  Its actions are pinned to
version tags, not to commit hashes; the file says what is left to do.

## Repository layout

```
medivote/           the Python package
    codec.py        canonical JSON, tagged hashes
    crypto/         group, proofs, ring signatures, sealed boxes, keys
    tally/          counting rules
    protocol/       election definition, roll, ballots, key ceremony, decryption
    chain/          transactions, blocks, state, storage, consensus core
    backup/         archives, replication, restore
web/js/medivote/    JavaScript port of part of medivote/crypto/
web/tests/          JavaScript tests (Node built-ins only)
tests/unit/         Python unit tests
tests/interop/      Python and JavaScript checked against each other
tests/vectors/      test vectors shared by both (crypto_v1.json)
tools/              gen_vectors.py, bench_group.py
docs/               the documents listed below
legacy/             the old application; not used (see below)
```

## Two ballot modes

A ballot is a ranking of the candidates.  The election definition fixes one
of two modes ([`docs/PROTOCOL.md`](docs/PROTOCOL.md), sections 14 to 16).

* `encrypted_ranking`: the whole ranking is sealed to the trustees' key.
  The design is that the trustees open every ballot after the election
  closes, so the individual rankings become public without names.  It works
  with every counting rule and allows truncated rankings.
* `pairwise`: the voter encrypts one bit for each pair of candidates ("I
  rank A above B") and proves in zero knowledge that the bits form one
  complete ranking.  The encrypted bits of all ballots are added, and honest
  trustees decrypt only the totals.  It allows at most ten candidates, no
  truncation, and only the rules `ranked_pairs`, `schulze`, `minimax`,
  `copeland` and `borda`.

## A switchable counting rule, and a decision for the owner

The election definition also fixes the counting rule.  There are seven:
`condorcet_irv` (the default), `irv`, `ranked_pairs`, `schulze`, `minimax`,
`copeland` and `borda`.

"Ranked-choice voting" usually means instant runoff (`irv`).  The median
voter theorem points to a different winner: the candidate who beats every
other candidate head to head (the Condorcet winner).  The two can differ on
the same ballots.  The default, `condorcet_irv`, elects the Condorcet winner
when there is one and falls back to instant runoff when there is none.
Which rule an election should use is a decision for whoever runs it;
[`docs/PROTOCOL.md`](docs/PROTOCOL.md), section 17, sets out the question
with an example, and [`docs/TALLY_RULES.md`](docs/TALLY_RULES.md) says
exactly which variant of each rule is implemented.

The default rule needs the rankings, so it cannot be used with `pairwise`
ballots.

## Documents

* [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md): who the parties are, what
  each can do alone and together, and what is out of scope.
* [`docs/PROTOCOL.md`](docs/PROTOCOL.md): the cryptography as built, taken
  from the code.
* [`docs/OPERATIONS.md`](docs/OPERATIONS.md): keys, backups, restores, and
  what to do when a validator is lost.
* [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md): the design, and which
  parts of it exist.
* [`docs/TALLY_RULES.md`](docs/TALLY_RULES.md): the counting rules.
* [`SECURITY.md`](SECURITY.md) and [`CONTRIBUTING.md`](CONTRIBUTING.md).

## The old application: `legacy/`

The application that was in this repository before MediVote 2 lives under
[`legacy/`](legacy/README.md).  It is not used: nothing under `medivote/`,
`web/` or `tests/` imports from it, and the tests, the type check and the
CI workflow do not touch it.  [`docs/LEGACY_AUDIT.md`](docs/LEGACY_AUDIT.md)
records a review of it, which found that it cannot start and that it
contains hard-coded secrets.  Do not deploy it, run it or copy from it.

## License

MIT.  See [`LICENSE`](LICENSE).
