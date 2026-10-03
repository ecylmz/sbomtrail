.PHONY: install test lint typecheck verify-evidence verify-release verify replay lock-discrepancy-parity lock-discrepancy-acquire lock-discrepancy-run advisory-evidence advisory-composition

install:
	uv sync --extra dev

test:
	uv run --extra dev pytest

lint:
	uv run --extra dev ruff check src tests scripts

typecheck:
	uv run --extra dev mypy src/sbomtrail

verify-evidence:
	cd data/evidence && shasum -a 256 -c SHA256SUMS

verify-release:
	uv run python scripts/34_verify_release_evidence.py

verify: verify-evidence verify-release

# Needs controlled inputs and local mirrors. See README.md.
replay:
	test -n "$${BENCHMARK_OUTPUT}"
	uv run python scripts/33_revision_history_benchmark.py --output "$${BENCHMARK_OUTPUT}"

# Needs controlled inputs. See README.md.
lock-discrepancy-parity:
	uv run python scripts/35_revision_lock_discrepancy.py parity

lock-discrepancy-acquire:
	uv run python scripts/35_revision_lock_discrepancy.py acquire

lock-discrepancy-run:
	uv run python scripts/35_revision_lock_discrepancy.py run

# Needs the pinned OSV and GHAD archives named in data_sources.yaml.
advisory-evidence:
	uv run python scripts/23_revision_advisory_outputs.py --output data/reproduced/revision_v1/advisory

advisory-composition:
	uv run python scripts/36_advisory_fixed_event_by_record_type.py --output data/reproduced/advisory_fixed_event_by_record_type.csv
