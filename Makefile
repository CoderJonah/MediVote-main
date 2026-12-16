# Developer tasks for MediVote 2.  See CONTRIBUTING.md.
#
# Needs python3 (3.11 or newer) with cryptography, pytest and mypy installed.
# Use another interpreter with:  make check PYTHON=python3.12

PYTHON ?= python3

.PHONY: test test-slow typecheck check clean

# The tests, as configured in pyproject.toml.
test:
	$(PYTHON) -m pytest

# Only the tests marked slow.  pytest exits with status 5 when the marker
# selects no test at all; that is reported and is not treated as a failure.
# Every other non-zero status fails the target.
test-slow:
	@echo "$(PYTHON) -m pytest -m slow"
	@status=0; $(PYTHON) -m pytest -m slow || status=$$?; \
	if [ "$$status" -eq 5 ]; then \
		echo "No test is marked slow yet (pytest exit status 5)."; \
		exit 0; \
	fi; \
	exit "$$status"

# Static type check of the package.  Must report no errors.
typecheck:
	$(PYTHON) -m mypy medivote --ignore-missing-imports

# Everything CI runs.
check: test test-slow typecheck

# Remove caches and build output.  Leaves legacy/ and any data alone.
clean:
	rm -rf .pytest_cache .mypy_cache build dist medivote.egg-info
	find medivote tests -type d -name __pycache__ -prune -exec rm -rf {} +
