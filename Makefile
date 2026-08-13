.PHONY: reproduce validate verify-evidence plan-discovery diagnose-discovery materialize-discovery retrieve-repositories plan-git-acquisition execute-git-acquisition git-acquisition-evidence git-acquisition-evidence-bridge population-measurement advisory-evidence legacy-aggregate

reproduce:
	$(MAKE) validate
	$(MAKE) verify-evidence
	$(MAKE) plan-discovery
	$(MAKE) legacy-aggregate

validate:
	uv sync --extra analysis --extra dev --frozen
	uv run pytest
	uv run ruff check src tests scripts
	uv run mypy src/sbomtrail/revision

plan-discovery:
	uv run python scripts/19_revision_candidate_discovery.py

diagnose-discovery:
	uv run python scripts/26_revision_discovery_diagnostics.py --run-id "$${RUN_ID}"

materialize-discovery:
	uv run python scripts/20_revision_discovery_outputs.py --run-id "$${RUN_ID}"

retrieve-repositories:
	uv run python scripts/21_revision_repository_snapshots.py

plan-git-acquisition:
	uv run python scripts/22_revision_git_acquisition.py --repository-snapshot data/evidence/revision_v1/repositories/repository_snapshot.parquet --run-id revision-v1-example

execute-git-acquisition:
	test -n "$${RUN_ID}"
	uv run python scripts/22_revision_git_acquisition.py --repository-snapshot data/evidence/revision_v1/repositories/repository_snapshot.parquet --run-id "$${RUN_ID}" --execute

git-acquisition-evidence:
	uv run python scripts/25_revision_git_acquisition_evidence.py --repository-snapshot data/evidence/revision_v1/repositories/repository_snapshot.parquet --run-id "$${RUN_ID}"

git-acquisition-evidence-bridge:
	test -n "$${RUN_ID}"
	test -n "$${PUBLIC_MIRROR_COMMIT}"
	uv run python scripts/25_revision_git_acquisition_evidence.py --repository-snapshot data/evidence/revision_v1/repositories/repository_snapshot.parquet --run-id "$${RUN_ID}" --public-mirror-commit "$${PUBLIC_MIRROR_COMMIT}"

population-measurement:
	uv run python scripts/27_revision_population_measurement.py --repository-snapshot data/evidence/revision_v1/repositories/repository_snapshot.parquet --acquisition-summary "$${ACQUISITION_SUMMARY}" --run-id "$${RUN_ID}" --acquisition-code-commit "$${ACQUISITION_CODE_COMMIT}"

verify-evidence:
	cd data/evidence && shasum -a 256 -c SHA256SUMS

advisory-evidence:
	uv run python scripts/23_revision_advisory_outputs.py --output data/reproduced/revision_v1/advisory

legacy-aggregate:
	uv sync --extra analysis --frozen
	uv run python scripts/generate_tables.py
	uv run python scripts/generate_figures.py
