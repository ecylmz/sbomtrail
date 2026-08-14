.PHONY: reproduce validate verify-evidence verify-release plan-discovery execute-static-discovery diagnose-discovery materialize-discovery plan-initial-repositories execute-initial-repositories reverse-composite materialize-final-discovery candidate-labels nominal-pool retrieve-repositories plan-git-acquisition execute-git-acquisition git-acquisition-evidence git-acquisition-evidence-bridge population-measurement advisory-evidence feasibility-frontier history-benchmark

reproduce:
	$(MAKE) validate
	$(MAKE) verify-evidence
	$(MAKE) verify-release
	$(MAKE) plan-discovery

validate:
	uv sync --extra dev --frozen
	uv run pytest
	uv run ruff check src tests scripts
	uv run mypy src/sbomtrail/revision

verify-release:
	uv run python scripts/34_verify_release_evidence.py

plan-discovery:
	uv run python scripts/19_revision_candidate_discovery.py

execute-static-discovery:
	test -n "$${RUN_ID}"
	uv run python scripts/19_revision_candidate_discovery.py --run-id "$${RUN_ID}" --execute

diagnose-discovery:
	uv run python scripts/26_revision_discovery_diagnostics.py --run-id "$${RUN_ID}"

materialize-discovery:
	test -n "$${RUN_ID}"
	uv run python scripts/20_revision_discovery_outputs.py --run-id "$${RUN_ID}" --static-intermediate --output "$${STATIC_DISCOVERY_OUTPUT:-data/processed/revision_v1/static-discovery}"

plan-initial-repositories:
	test -n "$${STATIC_RUN_ID}"
	test -n "$${RUN_ID}"
	uv run python scripts/32_revision_initial_repositories.py --static-run-id "$${STATIC_RUN_ID}" --ready-source-snapshot "$${READY_SOURCE_SNAPSHOT:-data/evidence/revision_v1/repositories/repository_snapshot.parquet}" --run-id "$${RUN_ID}" --cache "$${DISCOVERY_CACHE:-data/cache/github/revision-v1-discovery}" --output "$${INITIAL_REPOSITORY_OUTPUT:-data/processed/revision_v1/initial-repositories}"

execute-initial-repositories:
	test -n "$${STATIC_RUN_ID}"
	test -n "$${RUN_ID}"
	uv run python scripts/32_revision_initial_repositories.py --static-run-id "$${STATIC_RUN_ID}" --ready-source-snapshot "$${READY_SOURCE_SNAPSHOT:-data/evidence/revision_v1/repositories/repository_snapshot.parquet}" --run-id "$${RUN_ID}" --cache "$${DISCOVERY_CACHE:-data/cache/github/revision-v1-discovery}" --work-root "$${INITIAL_REPOSITORY_WORK_ROOT:-data/cache/github/revision-v1-initial-repositories}" --git-cache "$${GIT_CACHE_ROOT:-data/cache/git/revision-v1}" --output "$${INITIAL_REPOSITORY_OUTPUT:-data/processed/revision_v1/initial-repositories}" --execute

reverse-composite:
	test -n "$${RUN_ID}"
	test -n "$${INITIAL_REPOSITORIES}"
	test -n "$${READY_SOURCE_SNAPSHOT}"
	uv run python scripts/30_revision_reverse_composite.py --static-run-id "$${RUN_ID}" --initial-repositories "$${INITIAL_REPOSITORIES}" --ready-source-snapshot "$${READY_SOURCE_SNAPSHOT}" --execute

materialize-final-discovery:
	test -n "$${RUN_ID}"
	test -n "$${COMPOSITE_MANIFEST}"
	test -n "$${COMPOSITE_EVIDENCE_ROOT}"
	uv run python scripts/20_revision_discovery_outputs.py --run-id "$${RUN_ID}" --composite-manifest "$${COMPOSITE_MANIFEST}" --evidence-root "$${COMPOSITE_EVIDENCE_ROOT}"

candidate-labels:
	test -n "$${CANDIDATE_IDENTITY_LEDGER}"
	test -n "$${TERMINAL_DISCOVERY_COMPOSITE}"
	test -n "$${FINAL_CANDIDATE_OUTPUT_MANIFEST}"
	uv run python scripts/31_revision_candidate_labels.py --candidate-identity-ledger "$${CANDIDATE_IDENTITY_LEDGER}" --terminal-discovery-composite "$${TERMINAL_DISCOVERY_COMPOSITE}" --final-candidate-output-manifest "$${FINAL_CANDIDATE_OUTPUT_MANIFEST}"

nominal-pool:
	test -n "$${RUN_ID}"
	test -n "$${CANDIDATE_LABEL_LEDGER}"
	test -n "$${CANDIDATE_LABEL_MANIFEST}"
	test -n "$${TERMINAL_DISCOVERY_COMPOSITE}"
	test -n "$${FINAL_CANDIDATE_OUTPUT_MANIFEST}"
	uv run python scripts/29_revision_nominal_pool.py --candidate-label-ledger "$${CANDIDATE_LABEL_LEDGER}" --candidate-label-manifest "$${CANDIDATE_LABEL_MANIFEST}" --terminal-discovery-composite "$${TERMINAL_DISCOVERY_COMPOSITE}" --final-candidate-output-manifest "$${FINAL_CANDIDATE_OUTPUT_MANIFEST}" --run-id "$${RUN_ID}"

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

feasibility-frontier:
	test -n "$${RUN_ID}"
	test -n "$${DISCOVERY_DIAGNOSTIC}"
	test -n "$${DISCOVERY_MANIFEST}"
	test -n "$${POPULATION_LEDGER}"
	test -n "$${POPULATION_MANIFEST}"
	if test -n "$${NOMINAL_POOL}" || test -n "$${NOMINAL_POOL_MANIFEST}"; then test -n "$${NOMINAL_POOL}"; test -n "$${NOMINAL_POOL_MANIFEST}"; test -n "$${NOMINAL_POOL_SOURCE_EVIDENCE}"; test -n "$${NOMINAL_POOL_EXCLUSIONS}"; test -n "$${NOMINAL_CANDIDATE_LABELS}"; test -n "$${NOMINAL_CANDIDATE_MANIFEST}"; test -n "$${NOMINAL_TERMINAL_DISCOVERY_COMPOSITE}"; test -n "$${NOMINAL_FINAL_CANDIDATE_OUTPUT_MANIFEST}"; fi
	uv run python -c 'import json, sys; p = json.load(open(sys.argv[1], encoding="utf-8")); assert p.get("status") == "COMPLETE" and p.get("candidate_outputs_authorized") is True, "discovery is not COMPLETE and authorized"' "$${DISCOVERY_DIAGNOSTIC}"
	set -- scripts/28_revision_feasibility_frontier.py --frontier-config configs/revision_v1/feasibility_frontier.yaml --population-ledger "$${POPULATION_LEDGER}" --population-manifest "$${POPULATION_MANIFEST}" --advisory-entries data/evidence/revision_v1/advisory/advisory_entries.parquet --advisory-summary data/evidence/revision_v1/advisory/advisory_source_summary.parquet --advisory-manifest data/evidence/revision_v1/advisory/manifest.json --discovery-diagnostic "$${DISCOVERY_DIAGNOSTIC}" --discovery-manifest "$${DISCOVERY_MANIFEST}" --output-directory "$${FRONTIER_OUTPUT_DIRECTORY:-data/reproduced/revision_v1/feasibility-frontier}" --run-id "$${RUN_ID}"; if test -n "$${NOMINAL_POOL}"; then set -- "$$@" --nominal-pool "$${NOMINAL_POOL}" --nominal-pool-manifest "$${NOMINAL_POOL_MANIFEST}" --nominal-pool-source-evidence "$${NOMINAL_POOL_SOURCE_EVIDENCE}" --nominal-pool-exclusions "$${NOMINAL_POOL_EXCLUSIONS}" --nominal-candidate-labels "$${NOMINAL_CANDIDATE_LABELS}" --nominal-candidate-manifest "$${NOMINAL_CANDIDATE_MANIFEST}" --nominal-terminal-discovery-composite "$${NOMINAL_TERMINAL_DISCOVERY_COMPOSITE}" --nominal-final-candidate-output-manifest "$${NOMINAL_FINAL_CANDIDATE_OUTPUT_MANIFEST}"; fi; uv run python "$$@"

history-benchmark:
	test -n "$${BENCHMARK_OUTPUT}"
	uv run python scripts/33_revision_history_benchmark.py --output "$${BENCHMARK_OUTPUT}"
