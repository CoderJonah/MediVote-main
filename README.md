# MediVote 2

MediVote 2 is a permissioned voting chain with anonymous, verifiable
ranked-choice ballots.  A fixed set of validators orders transactions.  A
voter proves "I am one of the registered keys" with a ring signature, without
saying which one.  The ballot is encrypted to a key that only a threshold of
trustees can use together.  Every proof can be checked by anyone.

## Status: read this before anything else

**Research quality.  Unaudited.  Not for binding elections.**

* No independent party has audited the design, the cryptography or the code.
* **It is not a working voting system yet.**  The cryptography, the election
  protocol as a library, the counting rules, the chain core (blocks, state,
  consensus, storage) and the backups are built and tested.  The pieces that
  join them are not in this tree:
  * no election transactions on the chain (the chain runs, but no code
    registers a handler for creating an election, casting a ballot or
    decrypting);
  * no networked node (consensus is tested in a simulator, in one process);
  * no command line and no `medivote verify`;
  * no web page (only a JavaScript library of the cryptography).

  `pyproject.toml` declares a `medivote` command that points at
  `medivote/cli.py`.  That file does not exist, so the command fails if you
  install the package.
* The elliptic-curve arithmetic is pure Python and **not constant time**.
* Version `2.0.0.dev0`.  Formats may still change.

Use it to study, test and review the design.  [`SECURITY.md`](SECURITY.md)
says how to report a problem.  [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md)
says who must be trusted for what, and what is out of scope.

## What is built

| Part | Where | State |
|---|---|---|
| Canonical JSON, tagged hashes | `medivote/codec.py` | built |
| secp256k1 group, Schnorr and Chaum-Pedersen proofs, exponential ElGamal, set-membership proofs, linkable ring signatures, sealed boxes, threshold keys, Ed25519 role signatures, Merkle trees, keystore | `medivote/crypto/` | built |
| Counting rules (seven rules, integers only) | `medivote/tally/` | built |
| Election definition, voter roll and rings, both ballot formats, key ceremony, decryption batches, voter key file | `medivote/protocol/` | built, as a library |
| Transactions, blocks, genesis, state with Merkle root, block store, mempool, transaction framework, Tendermint consensus core, sign guard, write-ahead log, one-node driver | `medivote/chain/` | built; no election logic plugged in |
| Encrypted signed archives, replication, restore with chain re-verification, key splitting | `medivote/backup/` | built |
| JavaScript port of the client-side cryptography | `web/js/medivote/` | built; byte-compatible with Python in the tests |
| Election transactions, tally on the chain, tie-break seed | | planned |
| Networked node, HTTP API, command line, universal verifier, web page | | planned |

## Repository layout

```
medivote/           the Python package (layers: codec, crypto, tally,
                    protocol, chain, backup)
web/js/medivote/    JavaScript port of the cryptography a voter's device needs
web/tests/          JavaScript tests (Node 22 built-ins, no packages)
tests/unit/         Python unit tests, one file per module, plus review tests
tests/interop/      Python and JavaScript checked against each other
tests/vectors/      cross-language test vectors (crypto_v1.json)
tools/              gen_vectors.py (regenerate the vectors), bench_group.py
docs/               ARCHITECTURE, PROTOCOL, THREAT_MODEL, OPERATIONS,
                    TALLY_RULES, LEGACY_AUDIT
legacy/             the previous code base: retired, see below
```

## Run the tests

You need Python 3.11 or newer with `cryptography`, `pytest` and `mypy`, and
Node 22 for the JavaScript tests.  Run everything from the repository root.

```sh
python3 -m pytest -m "not slow"                      # fast Python tests
python3 -m pytest -m slow                            # slow Python tests
python3 -m mypy medivote --ignore-missing-imports    # type check
node --test web/tests/                               # JavaScript tests
```

Or through `make`:

| Command | What it runs |
|---|---|
| `make test` | the fast Python tests |
| `make test-slow` | the slow Python tests |
| `make test-js` | the JavaScript tests |
| `make typecheck` | mypy |
| `make check` | `test` and `typecheck` |
| `make check-all` | everything CI runs |

Things to know:

* The suite has 3,880 Python tests (3,856 fast, 24 slow) and 217 JavaScript
  tests.  The fast tests take a few minutes; all of them take about five.
* `tests/interop/` starts `node`.  Those tests are skipped when `node` is not
  on the PATH, so a green Python run without Node has not checked that the
  two implementations agree.
* Three JavaScript tests are skipped unless `MEDIVOTE_SLOW=1` is set
  (`make test-js-all`).
* The CI workflow in `.github/workflows/ci.yml` has never run on GitHub.

## Two ballot modes

A ballot is a ranking of the candidates.  The election definition fixes one
of two modes.  Details: [`docs/PROTOCOL.md`](docs/PROTOCOL.md), sections 11
and 12.

* **`encrypted_ranking`**: the whole ranking is sealed to the trustees' key.
  After the election closes, the trustees open every ballot.  The individual
  rankings become public, without names.  Works with every counting rule and
  allows truncated rankings.
* **`pairwise`**: the voter encrypts one bit per pair of candidates ("I rank
  A above B") and proves in zero knowledge that the bits form one complete
  ranking.  The encrypted bits of all ballots are added, and honest trustees
  decrypt only the totals.  Works with the rules that need only the pairwise
  matrix, with at most ten candidates and no truncation.

In both modes a threshold of trustees who collude can decrypt single
ballots.  Neither mode stops that; see the threat model.

## A switchable counting rule

The election definition also fixes the counting rule.  There are seven:
`condorcet_irv` (the default), `irv`, `ranked_pairs`, `schulze`, `minimax`,
`copeland` and `borda`.

The switch exists because "ranked-choice voting" (instant runoff, `irv`) and
"the candidate who beats every other head to head" (the Condorcet winner)
can name different winners from the same ballots.  `condorcet_irv` elects the
Condorcet winner if there is one and falls back to instant runoff otherwise.
Every result reports the pairwise matrix and the Condorcet winner, and the
instant-runoff winner when rankings are available.
[`docs/TALLY_RULES.md`](docs/TALLY_RULES.md) says exactly which variant of
each rule is implemented and how ties are broken.

The counting rules are a library today.  No code on the chain calls them yet,
and the tie-break seed has no implemented source
(`docs/TALLY_RULES.md`, section 6, describes the plan).

## Documents

* [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md): the design, and what of it
  exists.
* [`docs/PROTOCOL.md`](docs/PROTOCOL.md): the cryptographic specification as
  built, taken from the code.
* [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md): assets, actors, who must be
  honest for each property, non-goals.
* [`docs/OPERATIONS.md`](docs/OPERATIONS.md): key ceremonies, backups,
  restore, what to monitor, and which steps have no tooling yet.
* [`docs/TALLY_RULES.md`](docs/TALLY_RULES.md): the counting rules.
* [`SECURITY.md`](SECURITY.md), [`CONTRIBUTING.md`](CONTRIBUTING.md).

## The old code: `legacy/`

The code that was in this repository before MediVote 2 was moved, unchanged,
to [`legacy/`](legacy/README.md).  It is kept for reference only.  It does
not work, its security features are placeholders, and it contains hard-coded
secrets that must be treated as public.  Nothing under `medivote/` imports
from it, and the tests, the type check and CI do not touch it.
[`docs/LEGACY_AUDIT.md`](docs/LEGACY_AUDIT.md) records what was found.  Do
not deploy, run or copy from it.

## License

MIT.  See [`LICENSE`](LICENSE).
