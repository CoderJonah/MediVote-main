# MediVote 2

MediVote 2 is a permissioned voting chain.  A fixed set of validators orders
transactions and signs blocks, and a ranked-choice election runs on that
chain from its creation to its count.  A voter signs a ballot with a ring
signature, which shows that one of a group of registered keys signed without
showing which, and encrypts the ranking to a key that only a threshold of
trustees can use together.  Every signature and proof on the chain can be
checked again by anyone who has the genesis file and a copy of the chain.

## The state it is in

**This code has had no outside security audit and must not be used for a
real election.**  The parts are joined and tested from end to end on one
machine, but never over a real network or in a real browser.
[`docs/STATUS.md`](docs/STATUS.md) says in plain words what is here, what
"tested" means, which decisions are the owner's to change, and the known
limits.

## Run the tests

You need Python 3.11 or newer with `cryptography`, `pytest` and `mypy`, and
Node 22.  The JavaScript uses no packages.  Run these from the repository
root:

```sh
python3 -m pytest -m "not slow"
python3 -m mypy medivote --ignore-missing-imports
node --test web/tests/
```

The same through `make`: `make test`, `make typecheck`, `make test-js`, or
`make check` for all three.  `make test-slow` runs the Python tests marked
slow.

Things to know:

* `tests/interop/` and `tests/integration/test_web_against_node.py` start
  `node` to check the JavaScript code against the Python code.  Those tests
  are skipped when `node` is not on the `PATH`, so a green Python run on a
  machine without Node has not checked that the two agree.
* Some JavaScript tests are skipped unless the environment variable
  `MEDIVOTE_SLOW` is set to `1`.
* The workflow in `.github/workflows/ci.yml` runs on every push and pull
  request: the fast tests and the type check on Python 3.11, 3.12 and 3.13,
  the slow tests on Python 3.13, and the JavaScript tests on Node 22.

## Where to start reading

1. [`docs/STATUS.md`](docs/STATUS.md): where things stand.
2. [`docs/QUICKSTART.md`](docs/QUICKSTART.md): a chain and an election on
   your own machine, step by step.
3. [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md): the design and the code
   map.
4. [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md): who can do what, and
   what stops them.

Then, as needed: [`docs/PROTOCOL.md`](docs/PROTOCOL.md) (the cryptography),
[`docs/TRANSACTIONS.md`](docs/TRANSACTIONS.md) (the election on the chain),
[`docs/TALLY_RULES.md`](docs/TALLY_RULES.md) (the counting rules and how to
choose one), [`docs/OPERATIONS.md`](docs/OPERATIONS.md) (keys, backups and
restores), [`docs/AUDIT.md`](docs/AUDIT.md) (checking an election again),
[`docs/WEBSITE.md`](docs/WEBSITE.md) (the website and how to put it online),
[`docs/BROWSER_CHECKLIST.md`](docs/BROWSER_CHECKLIST.md) (both pages in real
browsers), [`SECURITY.md`](SECURITY.md) and
[`CONTRIBUTING.md`](CONTRIBUTING.md).

## Repository layout

```
medivote/           the Python package
    codec.py        canonical JSON, tagged hashes
    crypto/         group, proofs, ring signatures, sealed boxes, keys
    tally/          counting rules, analysis, plain-words report
    protocol/       election definition, roll, ballots, key ceremony, decryption
    chain/          transactions, blocks, state, storage, consensus
    election/       the election as transactions on the chain
    node/           the node: links to other nodes, HTTP interface
    client/         an HTTP client that checks what a node tells it
    audit/          the auditor
    backup/         archives, replication, restore
    cli/            the `medivote` command
web/                the website (index.html, site/), the plain voting page
                    (plain.html, app.mjs), and what both use (ui/, js/medivote/)
web/tests/          JavaScript tests (Node built-ins only)
tests/unit/         Python unit tests
tests/integration/  whole elections, also over several nodes
tests/interop/      Python and JavaScript checked against each other
tests/vectors/      test vectors shared by both
tools/              test-vector generators, the practice chain, a benchmark
docs/               the documents listed above
legacy/             the old application; not used (see below)
```

## The old application: `legacy/`

The application that was in this repository before MediVote 2 lives under
[`legacy/`](legacy/README.md).  It is not used: nothing under `medivote/`,
`web/` or `tests/` imports from it.  [`docs/LEGACY_AUDIT.md`](docs/LEGACY_AUDIT.md)
records a review of it, which found that it cannot start and that it
contains hard-coded secrets.  Do not deploy it, run it or copy from it.

## License

MIT.  See [`LICENSE`](LICENSE).
