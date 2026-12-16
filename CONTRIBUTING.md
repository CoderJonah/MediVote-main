# Contributing to MediVote 2

Read [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) before you write code.  It
is the design the code is built to.  Where the code and that document
disagree, that is a bug in one of them: fix it and say which.

[`SECURITY.md`](SECURITY.md) says what state the project is in and how to
report a vulnerability.  Do not report one through a public issue or pull
request.

## Set up

You need Python 3.11 or newer.

```sh
python3 -m venv .venv && . .venv/bin/activate    # optional
pip install cryptography pytest mypy
```

That is the whole tool chain.  The code itself may use only the Python
standard library and the `cryptography` package (goal 5 in section 1 of the
architecture).  A new dependency enlarges the trusted base, so raise it for
discussion before you write code that needs one.

## Run the checks

```sh
python3 -m pytest                                    # the tests
python3 -m pytest -m slow                            # only the tests marked slow
python3 -m mypy medivote --ignore-missing-imports    # type check
```

The same through `make`:

| Command | What it runs |
|---|---|
| `make test` | `python3 -m pytest` |
| `make test-slow` | `python3 -m pytest -m slow` |
| `make typecheck` | `python3 -m mypy medivote --ignore-missing-imports` |
| `make check` | all three |
| `make clean` | removes caches and build output |

Things to know:

* Run the commands from the repository root.  The pytest settings are in
  `pyproject.toml`.
* As configured today, a plain `python3 -m pytest` also runs the tests marked
  slow.  For a quick loop use `python3 -m pytest -m "not slow"`.
* Markers are strict: a marker that is not declared in `pyproject.toml` is an
  error.  Mark long-running tests with `@pytest.mark.slow`.
* The type check must report no errors.  Use type hints everywhere.
* CI (`.github/workflows/ci.yml`) runs the tests and the type check on Python
  3.11, 3.12 and 3.13, and the slow tests again on 3.13.  Run `make check`
  before you open a pull request so that it passes there too.

## The layering rule

Section 6 of the architecture lists the code from the foundation upwards:

1. `medivote/codec.py`, `medivote/errors.py`
2. `medivote/crypto/`
3. `medivote/tally/`
4. `medivote/protocol/`
5. `medivote/chain/`
6. `medivote/backup/`
7. `medivote/node/`
8. `medivote/verifier.py`, `medivote/cli.py`

**A module may import from its own layer and from the layers listed before
it, never from a layer listed after it.**  `crypto` never imports `chain`;
`chain` may import `protocol`, `tally`, `crypto` and `codec`.  If a lower
layer seems to need something from a higher one, the thing is in the wrong
place: move it down or pass it in as an argument.

Nothing under `medivote/` or `tests/` imports from `legacy/`, and the files
under `legacy/` are not edited (see [`legacy/README.md`](legacy/README.md)).

## Conventions

These are the conventions of section 7 of the architecture.  Every module
follows them.

* **Encoding.**  Bytes travel as lower-case hex.  Points are 33-byte
  compressed secp256k1.  Scalars are 32 bytes, big endian.
* **Wire objects.**  Every object on the wire has `to_obj()` and a strict
  `from_obj()`.  `from_obj()` demands the exact key set and the exact types,
  rejects a `bool` where an `int` is expected, and enforces length limits.
* **Errors.**  Decoding raises (an error type from `medivote/errors.py`).
  Verifying returns `False`; it does not raise on input that is well typed
  but hostile.
* **Hashes.**  Every hash is `codec.tagged_hash` with a tag of the form
  `medivote/<module>/<purpose>`.
* **Fiat-Shamir.**  Every challenge is made by `crypto.sigma.challenge` and
  hashes all bases, all public values, all commitments and a context.
  Leaving part of the statement out of the challenge is a vulnerability.
* **Randomness.**  Secrets come from `secrets`, never from `random`.  Proof
  nonces come from `crypto.sigma.derive_nonce` (hedged).
* **Timing.**  The group arithmetic is pure Python and not constant time.
  That is a known limit of this reference implementation; do not claim
  otherwise in code or documentation.

From section 3 (layer 9) of the architecture: one canonical encoding, size
limits on everything that is decoded, and no `pickle`, no `eval` and no floats
in anything a result or a hash depends on.  The project's working rules add:
no `exec`, `marshal`, `shelve`, `yaml` or `subprocess` in `medivote/`, and
`random` only in test or simulation code.

## Tests

**A security-relevant change needs a test that fails without it.**  If you add
a check, add a test that passes with the check and fails when the check is
removed, and say in the pull request that you saw it fail.  A fix for a
vulnerability comes with a test that reproduces the vulnerability.

A good set of tests for a module covers:

* the honest path;
* every rejection path, one test per reason for rejecting;
* an encode and decode round trip for every wire object;
* tampering with each field of a signed or proven object, one field at a
  time.

Never weaken, skip or delete a test to get a green run.  If something does
not work, say so.

## Pull requests

* Keep `make check` green.
* Say what you changed, how you tested it, and what you did not verify.
* If the change alters the design, change `docs/ARCHITECTURE.md` in the same
  pull request.
* Never commit keys, keystores, passwords, voter data, chain data or backups
  (see the last section of `SECURITY.md`).
