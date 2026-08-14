from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

import pyarrow as pa  # type: ignore[import-untyped]
import pyarrow.parquet as pq  # type: ignore[import-untyped]
import pytest

from sbomtrail.io import sha256_file
from sbomtrail.revision.feasibility_frontier import (
    EXPECTED_POINTS_PER_ECOSYSTEM,
    FrontierOutputs,
    FrontierState,
    build_feasibility_frontier,
)
from sbomtrail.revision.nominal_pool import (
    CANDIDATE_LABEL_SCHEMA,
    CANDIDATE_LABEL_SOURCE_CLOSURE_PATHS,
    DISCOVERY_BINDING_SOURCE_PATHS,
    EXCLUSION_SCHEMA,
    NOMINAL_POOL_SOURCE_CLOSURE_PATHS,
    PAIR_SCHEMA,
    SOURCE_EVIDENCE_SCHEMA,
    candidate_label_id,
)
from sbomtrail.revision.repository_acquisition import CodeProvenance, SourceFileHash

ROOT = Path(__file__).resolve().parents[1]
CONFIG = ROOT / "configs/revision_v1/feasibility_frontier.yaml"
CODE_COMMIT = "a" * 40


def _write_parquet(path: Path, rows: list[dict[str, Any]], schema: pa.Schema) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    pq.write_table(
        pa.Table.from_pylist(rows, schema=schema),
        path,
        compression="zstd",
        use_dictionary=False,
        write_statistics=True,
        data_page_version="1.0",
        version="2.6",
    )


def _write_manifest(
    path: Path,
    outputs: list[Path],
    *,
    key: str,
    extra: dict[str, object] | None = None,
) -> None:
    payload = {
        "schema_version": 1,
        key: {output.name: sha256_file(output) for output in outputs},
    }
    payload.update(extra or {})
    path.write_text(json.dumps(payload, sort_keys=True) + "\n", encoding="utf-8")


def _fixture_inputs(
    tmp_path: Path,
    *,
    discovery_complete: bool = True,
    temporal_indeterminate: bool = False,
    ghad_fixed_count: int = 7,
) -> dict[str, Path]:
    population = tmp_path / "population/repository_ecosystem_ledger.parquet"
    population_schema = pa.schema(
        [
            pa.field("canonical_repository", pa.string(), nullable=False),
            pa.field("ecosystem", pa.string(), nullable=False),
            pa.field("window_months", pa.int32(), nullable=False),
            pa.field("workflow_classification", pa.string(), nullable=False),
            pa.field("temporal_classification", pa.string(), nullable=False),
            pa.field("dependency_classification", pa.string(), nullable=False),
        ]
    )
    population_rows: list[dict[str, Any]] = []
    for index in range(100):
        repository = f"candidate/repo-{index:03d}"
        for ecosystem in ("npm", "Maven", "PyPI"):
            for window, temporal_count in ((6, 40), (12, 60)):
                temporal = "POSITIVE" if index < temporal_count else "NEGATIVE"
                if temporal_indeterminate and ecosystem == "npm" and window == 12 and index == 0:
                    temporal = "INDETERMINATE"
                if ecosystem == "Maven":
                    dependency = "NOT_APPLICABLE"
                elif temporal == "POSITIVE":
                    dependency = "POSITIVE" if index < int(temporal_count * 0.8) else "NEGATIVE"
                else:
                    dependency = "NEGATIVE"
                population_rows.append(
                    {
                        "canonical_repository": repository,
                        "ecosystem": ecosystem,
                        "window_months": window,
                        "workflow_classification": "POSITIVE",
                        "temporal_classification": temporal,
                        "dependency_classification": dependency,
                    }
                )
    _write_parquet(population, population_rows, population_schema)
    population_manifest = tmp_path / "population/measurement_manifest.json"
    _write_manifest(population_manifest, [population], key="outputs_sha256")

    advisory = tmp_path / "advisory/advisory_entries.parquet"
    advisory_schema = pa.schema(
        [
            pa.field("advisory_source", pa.string(), nullable=False),
            pa.field("withdrawn", pa.bool_(), nullable=False),
            pa.field("ecosystem", pa.string(), nullable=False),
            pa.field("normalized_events_json", pa.string(), nullable=False),
        ]
    )
    advisory_rows: list[dict[str, Any]] = []
    for source in ("osv-bulk", "github-advisory-database"):
        fixed_count = 7 if source == "osv-bulk" else ghad_fixed_count
        for ecosystem in ("npm", "Maven", "PyPI"):
            for index in range(10):
                events = (
                    [{"introduced": "0"}, {"fixed": "2.0.0"}]
                    if index < fixed_count
                    else [{"introduced": "0"}]
                )
                advisory_rows.append(
                    {
                        "advisory_source": source,
                        "withdrawn": False,
                        "ecosystem": ecosystem,
                        "normalized_events_json": json.dumps(
                            {
                                "ranges": [{"events": events, "repo": None, "type": "SEMVER"}],
                                "versions": [],
                            },
                            sort_keys=True,
                        ),
                    }
                )
    _write_parquet(advisory, advisory_rows, advisory_schema)
    summary = tmp_path / "advisory/advisory_source_summary.parquet"
    summary_schema = pa.schema(
        [
            pa.field("source", pa.string(), nullable=False),
            pa.field("normalized_entries", pa.int64(), nullable=False),
        ]
    )
    _write_parquet(
        summary,
        [
            {"source": "osv-bulk", "normalized_entries": 30},
            {"source": "github-advisory-database", "normalized_entries": 30},
        ],
        summary_schema,
    )
    advisory_manifest = tmp_path / "advisory/manifest.json"
    _write_manifest(advisory_manifest, [advisory, summary], key="outputs")

    discovery = tmp_path / "discovery/discovery_diagnostic_summary.json"
    discovery.parent.mkdir(parents=True)
    discovery.write_text(
        json.dumps(
            {
                "status": "COMPLETE" if discovery_complete else "DISCOVERY_INCOMPLETE",
                "candidate_outputs_authorized": discovery_complete,
            },
            sort_keys=True,
        )
        + "\n",
        encoding="utf-8",
    )
    discovery_manifest = tmp_path / "discovery/diagnostic_manifest.json"
    _write_manifest(discovery_manifest, [discovery], key="outputs")

    pool = tmp_path / "pool/nominal_pool_pairs.parquet"
    raw_labels = [f"pool/repo-{index:03d}" for index in range(500)] + ["candidate/repo-000"]
    _write_parquet(
        pool,
        [
            {
                "source_id": "github-100k-sboms",
                "normalized_source_repository_label": f"pool/repo-{index:03d}",
                "ecosystem": ecosystem,
                "source_document_count": 1,
            }
            for ecosystem in ("npm", "Maven", "PyPI")
            for index in range(500)
        ],
        PAIR_SCHEMA,
    )
    source_evidence = tmp_path / "pool/nominal_pool_source_evidence.parquet"
    evidence_rows = [
        {
            "source_id": "github-100k-sboms",
            "source_member": f"{ecosystem}/{index:03d}.json",
            "source_document_index": 1,
            "source_document_id": f"{ecosystem}/{index:03d}.json#1",
            "raw_source_repository_references_json": json.dumps([label], separators=(",", ":")),
            "raw_ecosystem_external_references_json": json.dumps(
                [
                    {
                        "referenceType": "purl",
                        "referenceLocator": (
                            f"pkg:{ {'npm': 'npm', 'Maven': 'maven', 'PyPI': 'pypi'}[ecosystem] }"
                            "/example/package@1.0.0"
                        ),
                    }
                ],
                separators=(",", ":"),
            ),
            "normalized_source_repository_label": label,
            "label_parse_status": "RESOLVED",
            "ecosystems_json": json.dumps([ecosystem], separators=(",", ":")),
            "parsing_provenance": "SPDX_DESCRIBED_PACKAGE_SOURCE_LABEL_SYNTAX_NORMALIZATION_V1",
        }
        for ecosystem in ("npm", "Maven", "PyPI")
        for index, label in enumerate(raw_labels)
    ]
    _write_parquet(source_evidence, evidence_rows, SOURCE_EVIDENCE_SCHEMA)
    exclusions = tmp_path / "pool/nominal_pool_candidate_exclusions.parquet"
    candidate_labels = tmp_path / "candidate/candidate_labels.parquet"
    candidate_provenance = json.dumps(
        {"fixture": "frontier"}, sort_keys=True, separators=(",", ":")
    )
    candidate_id = candidate_label_id(
        candidate_record_id="candidate-000",
        candidate_label="candidate/repo-000",
        normalized_candidate_label="candidate/repo-000",
        label_class="canonical",
        candidate_source_provenance_json=candidate_provenance,
    )
    _write_parquet(
        candidate_labels,
        [
            {
                "candidate_label_id": candidate_id,
                "candidate_record_id": "candidate-000",
                "candidate_label": "candidate/repo-000",
                "normalized_candidate_label": "candidate/repo-000",
                "label_class": "canonical",
                "candidate_source_provenance_json": candidate_provenance,
            }
        ],
        CANDIDATE_LABEL_SCHEMA,
    )
    candidate_ledger_sha = sha256_file(candidate_labels)
    candidate_manifest = tmp_path / "candidate/candidate_manifest.json"
    candidate_source_hashes = {
        path: hashlib.sha256(f"candidate-source:{path}".encode()).hexdigest()
        for path in CANDIDATE_LABEL_SOURCE_CLOSURE_PATHS
    }
    candidate_source_files = tuple(
        SourceFileHash(path, digest) for path, digest in sorted(candidate_source_hashes.items())
    )
    candidate_source_bundle = hashlib.sha256(
        json.dumps(candidate_source_hashes, sort_keys=True, separators=(",", ":")).encode() + b"\n"
    ).hexdigest()
    candidate_code_provenance = CodeProvenance(
        3,
        "private_research_workspace",
        CODE_COMMIT,
        candidate_source_files,
        candidate_source_bundle,
        CODE_COMMIT,
        None,
    )
    terminal_source_manifest = [
        {"path": path, "sha256": candidate_source_hashes[path]}
        for path in sorted(DISCOVERY_BINDING_SOURCE_PATHS)
    ]
    source_tree_hash = hashlib.sha256(
        (
            json.dumps(terminal_source_manifest, sort_keys=True, separators=(",", ":")) + "\n"
        ).encode()
    ).hexdigest()
    static_run_hash = "7" * 64
    discovery_config_hash = candidate_source_hashes["configs/revision_v1/discovery_queries.yaml"]
    composite = tmp_path / "discovery-evidence/composite.json"
    composite.parent.mkdir(parents=True, exist_ok=True)
    composite_identity = composite.parent / "outputs/candidate_identities.parquet"
    composite_identity.parent.mkdir(parents=True, exist_ok=True)
    composite_identity.write_bytes(b"fixture-candidate-identities\n")
    composite.write_text(
        json.dumps(
            {
                "schema_version": 1,
                "status": "DISCOVERY_FIXED_POINT",
                "static_run": {"path": "static.json", "sha256": static_run_hash},
                "ready_source_snapshot": {"path": "ready.json", "sha256": "1" * 64},
                "initial_repository_snapshot": {
                    "path": "initial-repositories.json",
                    "sha256": "5" * 64,
                },
                "ref_resolution_ledger": {
                    "path": "ref-resolutions/ledger.json",
                    "sha256": "6" * 64,
                },
                "seed_manifest": {"path": "seed.json", "sha256": "2" * 64},
                "iterations": [],
                "terminal_coordinate_sha256": "3" * 64,
                "outputs": {
                    "candidate_identities.parquet": {
                        "path": "outputs/candidate_identities.parquet",
                        "sha256": sha256_file(composite_identity),
                    }
                },
                "source_manifest": terminal_source_manifest,
                "source_tree_sha256": source_tree_hash,
                "invocation": {"path": "invocation.json", "sha256": "4" * 64},
            },
            sort_keys=True,
        )
        + "\n",
        encoding="utf-8",
    )
    final_candidate_manifest = tmp_path / "final-discovery/manifest.json"
    final_candidate_manifest.parent.mkdir(parents=True, exist_ok=True)
    final_outputs = {
        "candidate_identities.parquet": b"fixture-candidate-identities\n",
        "discovery_overlap.parquet": b"fixture-overlap\n",
        "discovery_yield.parquet": b"fixture-yield\n",
        "query_completeness.parquet": b"fixture-completeness\n",
        "recall_membership.parquet": b"fixture-membership\n",
    }
    final_hashes = {}
    for name, content in final_outputs.items():
        output = final_candidate_manifest.parent / name
        output.write_bytes(content)
        final_hashes[name] = sha256_file(output)
    final_candidate_manifest.write_text(
        json.dumps(
            {
                "schema_version": 2,
                "status": "DISCOVERY_FIXED_POINT",
                "composite_manifest_sha256": sha256_file(composite),
                "run_manifest_sha256": static_run_hash,
                "discovery_config_sha256": discovery_config_hash,
                "source_tree_sha256": source_tree_hash,
                "source_manifest": terminal_source_manifest,
                "run_id": "fixture-discovery",
                "static_query_count": 85,
                "dynamic_query_count": 0,
                "iteration_count": 0,
                "unique_repository_count": 1,
                "unique_blob_count": 1,
                "outputs": final_hashes,
            },
            sort_keys=True,
        )
        + "\n",
        encoding="utf-8",
    )
    candidate_manifest.write_text(
        json.dumps(
            {
                "schema_version": 2,
                "status": "COMPLETE",
                "unit": "unique_normalized_candidate_repository_label",
                "scope": "complete_revised_primary_verification_universe",
                "id_rule": "sha256_canonical_json_candidate_label_row_v1",
                "row_count": 1,
                "label_class_counts": {"canonical": 1},
                "outputs_sha256": {candidate_labels.name: candidate_ledger_sha},
                "discovery_binding": {
                    "status": "DISCOVERY_FIXED_POINT",
                    "terminal_composite_sha256": sha256_file(composite),
                    "final_candidate_output_manifest_sha256": sha256_file(final_candidate_manifest),
                    "static_run_manifest_sha256": static_run_hash,
                    "discovery_config_sha256": discovery_config_hash,
                    "source_tree_sha256": source_tree_hash,
                },
                "invocation_commit": CODE_COMMIT,
                "executor_role": "private_research_workspace",
                "dependency_lock_sha256": candidate_source_hashes["uv.lock"],
                "methodology_sha256": candidate_source_hashes[
                    "configs/revision_v1/methodology.yaml"
                ],
                "discovery_query_config_file_sha256": candidate_source_hashes[
                    "configs/revision_v1/discovery_queries.yaml"
                ],
                "source_closure": candidate_code_provenance.payload(),
                "source_closure_bundle_sha256": candidate_source_bundle,
                "outcome_data_used": False,
            },
            indent=2,
            sort_keys=True,
        )
        + "\n",
        encoding="utf-8",
    )
    candidate_manifest_sha = sha256_file(candidate_manifest)
    exclusion_rows = [
        {
            "source_id": "github-100k-sboms",
            "normalized_source_repository_label": "candidate/repo-000",
            "ecosystem": ecosystem,
            "source_document_count": 1,
            "candidate_label_id": candidate_id,
            "matched_candidate_label": "candidate/repo-000",
            "candidate_label_class": "canonical",
            "candidate_ledger_sha256": candidate_ledger_sha,
            "candidate_manifest_sha256": candidate_manifest_sha,
        }
        for ecosystem in ("npm", "Maven", "PyPI")
    ]
    _write_parquet(exclusions, exclusion_rows, EXCLUSION_SCHEMA)
    source_hashes = {path: "f" * 64 for path in NOMINAL_POOL_SOURCE_CLOSURE_PATHS}
    source_hashes["data_sources.yaml"] = "2" * 64
    source_hashes["configs/revision_v1/methodology.yaml"] = "3" * 64
    source_hashes["uv.lock"] = "4" * 64
    files = tuple(SourceFileHash(path, digest) for path, digest in sorted(source_hashes.items()))
    bundle = hashlib.sha256(
        json.dumps(source_hashes, sort_keys=True, separators=(",", ":")).encode() + b"\n"
    ).hexdigest()
    provenance = CodeProvenance(
        3, "private_research_workspace", CODE_COMMIT, files, bundle, CODE_COMMIT, None
    )
    outputs = [pool, source_evidence, exclusions]
    per_ecosystem = {
        ecosystem: {
            "resolved_repository_label_documents": 501,
            "unresolved_repository_label_documents": 0,
            "ambiguous_repository_label_documents": 0,
            "pair_observations": 501,
            "raw_unique_source_label_pairs": 501,
            "excluded_unique_source_label_pairs": 1,
            "unmatched_unique_source_label_pairs": 500,
            "status": "COMPLETE",
        }
        for ecosystem in ("npm", "Maven", "PyPI")
    }
    pool_manifest = tmp_path / "pool/manifest.json"
    _write_manifest(
        pool_manifest,
        outputs,
        key="outputs_sha256",
        extra={
            "schema_version": 2,
            "source_id": "github-100k-sboms",
            "status": "COMPLETE",
            "source_unit": "unique_normalized_source_repository_label_ecosystem_pair",
            "unit": "unique_normalized_source_labels_without_an_exact_candidate_label_match",
            "outcome_data_used": False,
            "source_artifact_sha256": "1" * 64,
            "source_registry_sha256": "2" * 64,
            "methodology_sha256": "3" * 64,
            "dependency_lock_sha256": "4" * 64,
            "invocation_commit": CODE_COMMIT,
            "executor_role": "private_research_workspace",
            "source_closure": provenance.payload(),
            "source_closure_bundle_sha256": bundle,
            "candidate_ledger": {
                "status": "COMPLETE",
                "unit": "unique_normalized_candidate_repository_label",
                "scope": "complete_revised_primary_verification_universe",
                "id_rule": "sha256_canonical_json_candidate_label_row_v1",
                "ledger_sha256": candidate_ledger_sha,
                "manifest_sha256": candidate_manifest_sha,
                "row_count": 1,
                "expansion_ecosystems": ["Maven", "PyPI", "npm"],
                "match_rule": "exact_normalized_label_equality",
            },
            "global_counts": {
                "archive_members": 1503,
                "documents_seen": 1503,
                "malformed_members": 0,
                "malformed_documents": 0,
                "documents_without_target_ecosystem": 0,
            },
            "ecosystem_completeness": per_ecosystem,
            "output_row_counts": {path.name: pq.read_metadata(path).num_rows for path in outputs},
            "output_schemas": {
                path.name: [
                    {"name": field.name, "type": str(field.type), "nullable": field.nullable}
                    for field in pq.read_schema(path)
                ]
                for path in outputs
            },
        },
    )
    return {
        "population": population,
        "population_manifest": population_manifest,
        "advisory": advisory,
        "summary": summary,
        "advisory_manifest": advisory_manifest,
        "discovery": discovery,
        "discovery_manifest": discovery_manifest,
        "pool": pool,
        "pool_manifest": pool_manifest,
        "pool_source_evidence": source_evidence,
        "pool_exclusions": exclusions,
        "candidate_labels": candidate_labels,
        "candidate_manifest": candidate_manifest,
        "candidate_composite": composite,
        "final_candidate_manifest": final_candidate_manifest,
    }


def _build(
    tmp_path: Path, inputs: dict[str, Path], name: str, *, pool: bool = True
) -> FrontierOutputs:
    return build_feasibility_frontier(
        frontier_config=CONFIG,
        population_ledger=inputs["population"],
        population_manifest=inputs["population_manifest"],
        advisory_entries=inputs["advisory"],
        advisory_summary=inputs["summary"],
        advisory_manifest=inputs["advisory_manifest"],
        discovery_diagnostic=inputs["discovery"],
        discovery_manifest=inputs["discovery_manifest"],
        nominal_pool=inputs["pool"] if pool else None,
        nominal_pool_manifest=inputs["pool_manifest"] if pool else None,
        nominal_pool_source_evidence=inputs["pool_source_evidence"] if pool else None,
        nominal_pool_exclusions=inputs["pool_exclusions"] if pool else None,
        nominal_candidate_labels=inputs["candidate_labels"] if pool else None,
        nominal_candidate_manifest=inputs["candidate_manifest"] if pool else None,
        nominal_terminal_discovery_composite=(inputs["candidate_composite"] if pool else None),
        nominal_final_candidate_output_manifest=(
            inputs["final_candidate_manifest"] if pool else None
        ),
        output_directory=tmp_path / name,
        run_id="synthetic-frontier",
        code_commit=CODE_COMMIT,
    )


def _historical(rows: list[dict[str, Any]], ecosystem: str) -> dict[str, Any]:
    matches = [
        row for row in rows if row["ecosystem"] == ecosystem and row["historical_design_point"]
    ]
    assert len(matches) == 1
    return matches[0]


def test_frontier_retains_grid_and_known_denominators(tmp_path: Path) -> None:
    inputs = _fixture_inputs(tmp_path)
    outputs = _build(tmp_path, inputs, "output")
    rows = pq.read_table(outputs.frontier_points).to_pylist()
    assert len(rows) == EXPECTED_POINTS_PER_ECOSYSTEM * 3
    counts = {
        ecosystem: sum(row["ecosystem"] == ecosystem for row in rows)
        for ecosystem in ("npm", "Maven", "PyPI")
    }
    assert counts == {
        "npm": EXPECTED_POINTS_PER_ECOSYSTEM,
        "Maven": EXPECTED_POINTS_PER_ECOSYSTEM,
        "PyPI": EXPECTED_POINTS_PER_ECOSYSTEM,
    }
    npm = _historical(rows, "npm")
    assert npm["observed_generation_signal_count"] == 100
    assert npm["generation_population_denominator"] == 100
    assert npm["observed_plausible_history_count"] == 60
    assert npm["plausible_history_denominator"] == 100
    assert npm["dependency_coverage_numerator"] == 48
    assert npm["dependency_coverage_denominator"] == 60
    assert npm["observed_dependency_coverage"] == 0.8
    assert npm["osv_fixed_event_numerator"] == 7
    assert npm["osv_fixed_event_denominator"] == 10
    assert npm["observed_nominal_pool_count"] == 500
    assert npm["nominal_pool_source_denominator"] == 501
    assert npm["nominal_pool_ratio_denominator"] == 100
    assert npm["observed_nominal_pool_ratio"] == 5.0
    assert npm["final_state"] == FrontierState.PASS.value
    assert npm["outcome_data_used"] is False
    maven = _historical(rows, "Maven")
    assert maven["historical_dependency_coverage_screen"] == "NOT_APPLICABLE"
    assert maven["observed_dependency_coverage"] is None
    assert maven["final_state"] == FrontierState.NOT_APPLICABLE.value

    transitions = pq.read_table(outputs.dimension_transitions).to_pylist()
    assert {row["change_class"] for row in transitions} == {
        "NUMERIC_THRESHOLD_CHANGE",
        "OBSERVATION_WINDOW_CHANGE",
        "ADVISORY_CONSTRUCT_CHANGE",
    }
    advisory_transitions = [
        row for row in transitions if row["dimension"] == "advisory_source_rule"
    ]
    assert {row["from_value_json"] for row in advisory_transitions} == {'"dual_source"'}
    assert {row["to_value_json"] for row in advisory_transitions} == {
        '"osv_only"',
        '"ghad_only"',
    }
    manifest = json.loads(outputs.manifest.read_text(encoding="utf-8"))
    assert manifest["grid"]["points_per_ecosystem"] == 5_832
    assert manifest["grid"]["total_points"] == 17_496
    assert "timestamp" not in json.dumps(manifest).lower()


def test_dual_source_threshold_passes_each_source_independently(tmp_path: Path) -> None:
    inputs = _fixture_inputs(tmp_path, ghad_fixed_count=6)
    rows = pq.read_table(_build(tmp_path, inputs, "output").frontier_points).to_pylist()
    base = {
        "ecosystem": "npm",
        "generation_signal_minimum": 100,
        "plausible_history_minimum": 60,
        "historical_dependency_coverage_minimum": 0.8,
        "explicit_fixed_event_minimum": 0.7,
        "nominal_pool_minimum": 500,
        "nominal_pool_ratio_minimum": 5.0,
        "observation_window_months": 12,
    }
    selected = {
        row["advisory_source_rule"]: row
        for row in rows
        if all(row[key] == value for key, value in base.items())
    }
    assert selected["osv_only"]["explicit_fixed_event_screen"] == "PASS"
    assert selected["ghad_only"]["explicit_fixed_event_screen"] == "FAIL"
    assert selected["dual_source"]["explicit_fixed_event_screen"] == "FAIL"


def test_incomplete_and_indeterminate_states_never_become_failures(tmp_path: Path) -> None:
    incomplete_inputs = _fixture_inputs(tmp_path / "incomplete", discovery_complete=False)
    incomplete_rows = pq.read_table(
        _build(tmp_path, incomplete_inputs, "incomplete-output").frontier_points
    ).to_pylist()
    assert {row["final_state"] for row in incomplete_rows} == {
        FrontierState.INCOMPLETE_DISCOVERY.value
    }

    indeterminate_inputs = _fixture_inputs(tmp_path / "indeterminate", temporal_indeterminate=True)
    indeterminate_rows = pq.read_table(
        _build(tmp_path, indeterminate_inputs, "indeterminate-output").frontier_points
    ).to_pylist()
    npm_12 = [
        row
        for row in indeterminate_rows
        if row["ecosystem"] == "npm" and row["observation_window_months"] == 12
    ]
    assert {row["final_state"] for row in npm_12} == {FrontierState.INDETERMINATE.value}
    assert all(row["plausible_history_screen"] == "INDETERMINATE" for row in npm_12)

    unavailable_pool_rows = pq.read_table(
        _build(tmp_path, indeterminate_inputs, "no-pool-output", pool=False).frontier_points
    ).to_pylist()
    assert all(row["nominal_pool_screen"] == "INDETERMINATE" for row in unavailable_pool_rows)


def test_nominal_pool_requires_source_unit_and_completeness_contract(tmp_path: Path) -> None:
    inputs = _fixture_inputs(tmp_path)
    manifest = json.loads(inputs["pool_manifest"].read_text(encoding="utf-8"))
    manifest["status"] = "INCOMPLETE"
    inputs["pool_manifest"].write_text(
        json.dumps(manifest, sort_keys=True) + "\n", encoding="utf-8"
    )
    try:
        _build(tmp_path, inputs, "output")
    except RuntimeError as error:
        assert "status does not reconcile" in str(error)
    else:
        raise AssertionError("incomplete nominal pool was accepted")


def test_nominal_pool_incompleteness_is_ecosystem_specific(tmp_path: Path) -> None:
    inputs = _fixture_inputs(tmp_path)
    evidence_rows = pq.read_table(inputs["pool_source_evidence"]).to_pylist()
    target = next(row for row in evidence_rows if row["source_document_id"] == "npm/000.json#1")
    target["normalized_source_repository_label"] = None
    target["label_parse_status"] = "UNRESOLVED"
    target["raw_source_repository_references_json"] = "[]"
    _write_parquet(inputs["pool_source_evidence"], evidence_rows, SOURCE_EVIDENCE_SCHEMA)
    pair_rows = [
        row
        for row in pq.read_table(inputs["pool"]).to_pylist()
        if not (
            row["normalized_source_repository_label"] == "pool/repo-000"
            and row["ecosystem"] == "npm"
        )
    ]
    _write_parquet(inputs["pool"], pair_rows, PAIR_SCHEMA)
    manifest = json.loads(inputs["pool_manifest"].read_text())
    manifest["status"] = "PARTIALLY_COMPLETE"
    npm = manifest["ecosystem_completeness"]["npm"]
    npm.update(
        {
            "resolved_repository_label_documents": 500,
            "unresolved_repository_label_documents": 1,
            "pair_observations": 500,
            "raw_unique_source_label_pairs": 500,
            "unmatched_unique_source_label_pairs": 499,
            "status": "INCOMPLETE",
        }
    )
    for path in (
        inputs["pool"],
        inputs["pool_source_evidence"],
        inputs["pool_exclusions"],
    ):
        manifest["outputs_sha256"][path.name] = sha256_file(path)
        manifest["output_row_counts"][path.name] = pq.read_metadata(path).num_rows
    inputs["pool_manifest"].write_text(
        json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    rows = pq.read_table(_build(tmp_path, inputs, "output").frontier_points).to_pylist()
    npm_rows = [row for row in rows if row["ecosystem"] == "npm"]
    assert {row["nominal_pool_screen"] for row in npm_rows} == {"INDETERMINATE"}
    assert {row["nominal_pool_ratio_screen"] for row in npm_rows} == {"INDETERMINATE"}
    maven = _historical(rows, "Maven")
    assert maven["observed_nominal_pool_count"] == 500


def test_nominal_pool_duplicate_pair_is_rejected_not_deduplicated(tmp_path: Path) -> None:
    inputs = _fixture_inputs(tmp_path)
    rows = pq.read_table(inputs["pool"]).to_pylist()
    rows.append(dict(rows[0]))
    _write_parquet(inputs["pool"], rows, PAIR_SCHEMA)
    manifest = json.loads(inputs["pool_manifest"].read_text())
    manifest["outputs_sha256"][inputs["pool"].name] = sha256_file(inputs["pool"])
    manifest["output_row_counts"][inputs["pool"].name] = len(rows)
    inputs["pool_manifest"].write_text(
        json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    with pytest.raises(RuntimeError, match="duplicate pair"):
        _build(tmp_path, inputs, "output")


def test_exclusion_must_match_authenticated_candidate_ledger_content(
    tmp_path: Path,
) -> None:
    inputs = _fixture_inputs(tmp_path)
    rows = pq.read_table(inputs["pool_exclusions"]).to_pylist()
    rows[0]["candidate_label_id"] = "f" * 64
    _write_parquet(inputs["pool_exclusions"], rows, EXCLUSION_SCHEMA)
    manifest = json.loads(inputs["pool_manifest"].read_text())
    manifest["outputs_sha256"][inputs["pool_exclusions"].name] = sha256_file(
        inputs["pool_exclusions"]
    )
    inputs["pool_manifest"].write_text(
        json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    with pytest.raises(RuntimeError, match="authenticated ledger content"):
        _build(tmp_path, inputs, "output")


def test_frontier_rejects_candidate_ledger_not_authenticated_by_pool(
    tmp_path: Path,
) -> None:
    inputs = _fixture_inputs(tmp_path)
    rows = pq.read_table(inputs["candidate_labels"]).to_pylist()
    rows[0]["candidate_source_provenance_json"] = json.dumps(
        {"fixture": "tampered"}, sort_keys=True, separators=(",", ":")
    )
    _write_parquet(inputs["candidate_labels"], rows, CANDIDATE_LABEL_SCHEMA)
    with pytest.raises(RuntimeError, match="ledger hash is not authenticated"):
        _build(tmp_path, inputs, "output")


def test_rehashed_tampered_source_label_fails_raw_reference_recomputation(
    tmp_path: Path,
) -> None:
    inputs = _fixture_inputs(tmp_path)
    evidence_rows = pq.read_table(inputs["pool_source_evidence"]).to_pylist()
    target = next(row for row in evidence_rows if row["source_document_id"] == "npm/000.json#1")
    target["normalized_source_repository_label"] = "tampered/repo"
    _write_parquet(inputs["pool_source_evidence"], evidence_rows, SOURCE_EVIDENCE_SCHEMA)
    pair_rows = pq.read_table(inputs["pool"]).to_pylist()
    pair = next(
        row
        for row in pair_rows
        if row["normalized_source_repository_label"] == "pool/repo-000"
        and row["ecosystem"] == "npm"
    )
    pair["normalized_source_repository_label"] = "tampered/repo"
    _write_parquet(inputs["pool"], pair_rows, PAIR_SCHEMA)
    manifest = json.loads(inputs["pool_manifest"].read_text())
    for path in (inputs["pool"], inputs["pool_source_evidence"]):
        manifest["outputs_sha256"][path.name] = sha256_file(path)
    inputs["pool_manifest"].write_text(
        json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    with pytest.raises(RuntimeError, match="does not recompute from raw references"):
        _build(tmp_path, inputs, "output")


def test_rehashed_duplicate_raw_source_reference_is_rejected(
    tmp_path: Path,
) -> None:
    inputs = _fixture_inputs(tmp_path)
    evidence_rows = pq.read_table(inputs["pool_source_evidence"]).to_pylist()
    target = next(row for row in evidence_rows if row["source_document_id"] == "npm/000.json#1")
    raw = json.loads(target["raw_source_repository_references_json"])
    target["raw_source_repository_references_json"] = json.dumps(
        [raw[0], raw[0]], separators=(",", ":")
    )
    _write_parquet(inputs["pool_source_evidence"], evidence_rows, SOURCE_EVIDENCE_SCHEMA)
    manifest = json.loads(inputs["pool_manifest"].read_text())
    manifest["outputs_sha256"][inputs["pool_source_evidence"].name] = sha256_file(
        inputs["pool_source_evidence"]
    )
    inputs["pool_manifest"].write_text(
        json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    with pytest.raises(RuntimeError, match="raw source references are not sorted and unique"):
        _build(tmp_path, inputs, "output")


def test_rehashed_tampered_ecosystem_fails_external_reference_recomputation(
    tmp_path: Path,
) -> None:
    inputs = _fixture_inputs(tmp_path)
    evidence_rows = pq.read_table(inputs["pool_source_evidence"]).to_pylist()
    target = next(row for row in evidence_rows if row["source_document_id"] == "npm/000.json#1")
    target["ecosystems_json"] = json.dumps(["PyPI"], separators=(",", ":"))
    _write_parquet(inputs["pool_source_evidence"], evidence_rows, SOURCE_EVIDENCE_SCHEMA)
    manifest = json.loads(inputs["pool_manifest"].read_text())
    manifest["outputs_sha256"][inputs["pool_source_evidence"].name] = sha256_file(
        inputs["pool_source_evidence"]
    )
    inputs["pool_manifest"].write_text(
        json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    with pytest.raises(RuntimeError, match="ecosystems do not recompute"):
        _build(tmp_path, inputs, "output")


def test_empty_archive_and_evidence_cannot_claim_complete(tmp_path: Path) -> None:
    inputs = _fixture_inputs(tmp_path)
    _write_parquet(inputs["pool"], [], PAIR_SCHEMA)
    _write_parquet(inputs["pool_source_evidence"], [], SOURCE_EVIDENCE_SCHEMA)
    _write_parquet(inputs["pool_exclusions"], [], EXCLUSION_SCHEMA)
    manifest = json.loads(inputs["pool_manifest"].read_text())
    manifest["global_counts"] = {
        "archive_members": 0,
        "documents_seen": 0,
        "malformed_members": 0,
        "malformed_documents": 0,
        "documents_without_target_ecosystem": 0,
    }
    manifest["ecosystem_completeness"] = {
        ecosystem: {
            "resolved_repository_label_documents": 0,
            "unresolved_repository_label_documents": 0,
            "ambiguous_repository_label_documents": 0,
            "pair_observations": 0,
            "raw_unique_source_label_pairs": 0,
            "excluded_unique_source_label_pairs": 0,
            "unmatched_unique_source_label_pairs": 0,
            "status": "COMPLETE",
        }
        for ecosystem in ("npm", "Maven", "PyPI")
    }
    manifest["status"] = "COMPLETE"
    for path in (
        inputs["pool"],
        inputs["pool_source_evidence"],
        inputs["pool_exclusions"],
    ):
        manifest["outputs_sha256"][path.name] = sha256_file(path)
        manifest["output_row_counts"][path.name] = 0
    inputs["pool_manifest"].write_text(
        json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    with pytest.raises(RuntimeError, match="completeness counts do not reconcile"):
        _build(tmp_path, inputs, "output")


def test_frontier_outputs_are_byte_deterministic(tmp_path: Path) -> None:
    inputs = _fixture_inputs(tmp_path)
    first = _build(tmp_path, inputs, "output-a")
    second = _build(tmp_path, inputs, "output-b")
    assert first.output_sha256 == second.output_sha256
