.PHONY: reproduce validate plan-discovery materialize-discovery retrieve-repositories plan-git-acquisition legacy-aggregate

reproduce:
	$(MAKE) validate
	$(MAKE) plan-discovery
	$(MAKE) legacy-aggregate

validate:
	uv sync --extra analysis --extra dev --frozen
	uv run pytest
	uv run ruff check src tests scripts
	uv run mypy src/sbomtrail/revision

plan-discovery:
	uv run python scripts/19_revision_candidate_discovery.py

materialize-discovery:
	uv run python scripts/20_revision_discovery_outputs.py

retrieve-repositories:
	uv run python scripts/21_revision_repository_snapshots.py

plan-git-acquisition:
	uv run python scripts/22_revision_git_acquisition.py --repository-snapshot data/evidence/revision_v1/repositories/repository_snapshot.parquet --run-id revision-v1-example

legacy-aggregate:
	uv sync --extra analysis --frozen
	uv run python scripts/generate_tables.py
	uv run python scripts/generate_figures.py
