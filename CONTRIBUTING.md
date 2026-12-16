# Contributing to MediVote 2

Read [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) before you write code.  It
is the design the code is built to.  Where the code and that document
disagree, that is a bug in one of them: fix it and say which.
[`docs/PROTOCOL.md`](docs/PROTOCOL.md) specifies the cryptography as built,
and [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md) says what holds and what
does not.

[`SECURITY.md`](SECURITY.md) says what state the project is in and how to
report a vulnerability.  Do not report one through a public issue or pull
request.

## Set up

You need Python 3.11 or newer and, for the JavaScript tests, Node 22.

```sh
python3 -m venv .venv && . .venv/bin/activate    # optional
pip install cryptography pytest mypy
```

That is the whole tool chain.  The JavaScript uses Node built-ins only:
there is nothing to install for it and no build step.

`pyproject.toml` allows Python 3.11 and newer.  So far the tests have been
run only on Python 3.13; 3.11 and 3.12 are untested.

The code under `medivote/` may use only the Python standard library and the
`cryptography` package (goal 5 in section 1 of the architecture).  A new
dependency enlarges the trusted base, so raise it for discussion before you
write code that needs one.

## Run the checks

Run these from the repository root:

```sh
python3 -m pytest -m "not slow"                      # the Python tests, without the slow ones
python3 -m mypy medivote --ignore-missing-imports    # type check
node --test web/tests/                               # the JavaScript tests
```

The same through `make`:

| Command | What it runs |
|---|---|
| `make test` | `python3 -m pytest -m "not slow"` |
| `make typecheck` | `python3 -m mypy medivote --ignore-missing-imports` |
| `make test-js` | `node --test web/tests/` |
| `make check` | the three above, in that order |
| `make test-slow` | `python3 -m pytest -m slow` |
| `make clean` | removes caches and build output |

Things to know:

* The pytest settings are in `pyproject.toml`.
* The fast Python tests took two to four minutes in the runs made for
  this file.  The tests marked slow are left out of `make check`; run them with `make test-slow` when you change
  what they cover.  A plain `python3 -m pytest` runs both.
* `tests/interop/` starts `node` to check the JavaScript code against the
  Python code.  Those tests are skipped when `node` is not on the `PATH`,
  so a green Python run on a machine without Node has not checked
  interoperability.
* Three JavaScript tests are skipped unless the environment variable
  `MEDIVOTE_SLOW` is set to `1`.
* Markers are strict: a marker that is not declared in `pyproject.toml` is an
  error.  Mark long-running tests with `@pytest.mark.slow`.
* The type check must report no errors.  Use type hints everywhere.
* The workflow in `.github/workflows/ci.yml` is written to run the fast
  tests and the type check on Python 3.11, 3.12 and 3.13, the slow tests
  once on 3.13, and the JavaScript tests on Node 22.  **It has never run on
  GitHub**, so do not read a missing red mark as a pass.  Run `make check`
  yourself before you open a pull request.

## The layering rule

Section 6 of the architecture lists the code from the foundation upwards:

1. `medivote/codec.py`, `medivote/errors.py`
2. `medivote/crypto/`
3. `medivote/tally/`
4. `medivote/protocol/`
5. `medivote/chain/`
6. `medivote/backup/`

**A module may import from its own layer and from the layers listed before
it, never from a layer listed after it.**  `crypto` never imports `chain`.
If a lower layer seems to need something from a higher one, the thing is in
the wrong place: move it down or pass it in as an argument.

Section 6 of the architecture also says what each package imports today.
The packages that are planned and not in this tree (`medivote/election/`,
`medivote/node/`, `medivote/cli/`, `medivote/audit/`) sit above the six
layers listed here.

Nothing under `medivote/`, `tests/`, `tools/` or `web/` imports from
`legacy/`, and the files under `legacy/` are not edited (see
[`legacy/README.md`](legacy/README.md)).

## Conventions

These are the conventions of section 7 of the architecture.

* **Encoding.**  Bytes travel as lower-case hex.  Points are 33-byte
  compressed secp256k1.  Scalars are 32 bytes, big endian.
* **Wire objects.**  Every object on the wire has `to_obj()` and a strict
  `from_obj()`.  `from_obj()` demands the exact key set and the exact types,
  rejects a `bool` where an `int` is expected, and enforces length limits.
* **Errors.**  Decoding raises (an error type from `medivote/errors.py`).
  Verifying returns `False`.
* **Hashes.**  Every protocol hash is `codec.tagged_hash` with a tag that
  starts with `medivote/`.  Section 7 of the architecture lists the
  exceptions, and section 18 of `docs/PROTOCOL.md` lists the tags in use.
  A new tag goes into that list.
* **Fiat-Shamir.**  Every challenge is made by `crypto.sigma.challenge` and
  hashes all bases, all public values, all commitments and a context.
  Leaving part of the statement out of the challenge is a vulnerability.
* **Randomness.**  Secrets come from `secrets`, never from `random`.  Proof
  nonces come from `crypto.sigma.derive_nonce` (hedged).  In `medivote/`,
  `random` is used only by the consensus simulator
  (`medivote/chain/consensus/sim.py`).
* **Timing.**  The group arithmetic is pure Python and not constant time.
  That is a known limit; do not claim otherwise in code or documentation.

From section 3 (layer 9) of the architecture: one canonical encoding, size
limits on what is decoded, and no `pickle` and no `eval`.  The canonical
encoding refuses floats.  The project's working rules add: no `exec`,
`marshal`, `shelve`, `yaml` or `subprocess` in `medivote/`.  (The
interoperability tests under `tests/interop/` use `subprocess` to start
`node`; that is test code.)

## Documentation

The documents are held to one rule: **every statement must be true of the
code in the tree, and somebody must have checked it.**  Run every command
you show.  Name only functions, files and numbers that exist.  Back a
security claim with a named test or module, or write it as a limit ("not
implemented", "not reviewed", "assumed").  Understating is fine;
overstating is not.  When you change code, change the documents that
describe it in the same pull request.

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
