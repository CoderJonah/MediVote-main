# Developer tasks for MediVote 2.  See CONTRIBUTING.md.
#
# Needs python3 (3.11 or newer) with cryptography, pytest and mypy installed,
# and Node 22 for the JavaScript tests.  Nothing here installs anything.
# Use another interpreter with:  make check PYTHON=python3.12
#
#   make test        the Python tests that are not marked slow
#   make typecheck   mypy over medivote/
#   make test-js     the JavaScript tests under web/tests/
#   make check       the three above, in that order
#
#   make test-slow   only the Python tests marked slow
#   make clean       remove caches and build output
#
# When this file was written, `make check` was run on Python 3.13 and
# Node 22 and passed.  `make test-slow` was not run then.

PYTHON ?= python3
NODE ?= node

.PHONY: test typecheck test-js check test-slow clean

# The Python tests that are not marked slow.  The other pytest settings
# (quiet output, strict markers) come from pyproject.toml.
#
# tests/interop/ starts `node` to check the JavaScript code against the
# Python code.  Those tests are skipped when node is not on the PATH, so a
# green run on a machine without Node has not checked interoperability.
test:
	$(PYTHON) -m pytest -m "not slow"

# Static type check of the package.  Must report no errors.
typecheck:
	$(PYTHON) -m mypy medivote --ignore-missing-imports

# The JavaScript tests.  They use Node built-ins only: no packages, no
# build step.  Three tests are skipped unless the environment variable
# MEDIVOTE_SLOW is set to 1.
test-js:
	$(NODE) --test web/tests/

# The three commands the README gives.
check: test typecheck test-js

# Only the Python tests marked slow.  If the marker selects no test, pytest
# exits with status 5 and this target fails.
test-slow:
	$(PYTHON) -m pytest -m slow

# Remove caches and build output.  Leaves legacy/ and any data alone.
clean:
	rm -rf .pytest_cache .mypy_cache build dist medivote.egg-info
	find medivote tests tools -type d -name __pycache__ -prune -exec rm -rf {} +
