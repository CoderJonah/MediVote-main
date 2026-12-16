# Developer tasks for MediVote 2.  See CONTRIBUTING.md.
#
# Needs python3 (3.11 or newer) with cryptography, pytest and mypy installed,
# and Node 22 for the JavaScript tests.  Nothing here installs anything.
# Use another interpreter with:  make check PYTHON=python3.12
#
# The whole Python suite takes about five minutes on one core, so it is split:
#
#   make test        the fast tests (everything not marked slow)
#   make test-slow   only the tests marked slow
#   make test-js     the JavaScript tests under web/tests/
#   make typecheck   mypy over medivote/
#
#   make check       test + typecheck: what CI runs on every Python version
#   make check-all   check + test-slow + test-js-all: everything CI runs

PYTHON ?= python3
NODE ?= node

.PHONY: test test-fast test-slow test-all test-js test-js-all typecheck check check-all clean

# The fast tests: everything not marked slow.  The other pytest settings
# (quiet output, strict markers) come from pyproject.toml.
#
# tests/interop/ starts `node` to check the JavaScript code against the
# Python code.  Those tests are skipped when node is not on the PATH, so a
# green run on a machine without Node has not checked interoperability.
test:
	$(PYTHON) -m pytest -m "not slow"

# The same thing under the name CI gives the job.
test-fast: test

# Only the tests marked slow.  If the marker selects no test, pytest exits
# with status 5 and this target fails: slow tests exist, so an empty
# selection means something is wrong.
test-slow:
	$(PYTHON) -m pytest -m slow

# Every Python test in one run, fast and slow.
test-all:
	$(PYTHON) -m pytest

# The JavaScript tests.  The directory form needs Node 22: it loads
# web/tests/package.json, which points at run_all.mjs.  Three tests are
# skipped unless MEDIVOTE_SLOW=1 is set; test-js-all sets it.
test-js:
	$(NODE) --test web/tests/

test-js-all:
	MEDIVOTE_SLOW=1 $(NODE) --test web/tests/

# Static type check of the package.  Must report no errors.
typecheck:
	$(PYTHON) -m mypy medivote --ignore-missing-imports

# The quick gate: what CI runs on every Python version of its matrix.
check: test typecheck

# Everything CI runs.
check-all: check test-slow test-js-all

# Remove caches and build output.  Leaves legacy/ and any data alone.
clean:
	rm -rf .pytest_cache .mypy_cache build dist medivote.egg-info
	find medivote tests -type d -name __pycache__ -prune -exec rm -rf {} +
