from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pyarrow as pa  # type: ignore[import-untyped]
import pyarrow.parquet as pq  # type: ignore[import-untyped]

from sbomtrail.io import sha256_file
from sbomtrail.revision.feasibility_frontier import (
    EXPECTED_POINTS_PER_ECOSYSTEM,
    FrontierOutputs,
    FrontierState,
    build_feasibility_frontier,
)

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
                                "ranges": [
                                    {"events": events, "repo": None, "type": "SEMVER"}
                                ],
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
    pool_schema = pa.schema(
        [
            pa.field("canonical_repository", pa.string(), nullable=False),
            pa.field("ecosystem", pa.string(), nullable=False),
        ]
    )
    _write_parquet(
        pool,
        [
            {"canonical_repository": f"pool/repo-{index:03d}", "ecosystem": ecosystem}
            for ecosystem in ("npm", "Maven", "PyPI")
            for index in range(500)
        ]
        + [
            {"canonical_repository": "candidate/repo-000", "ecosystem": ecosystem}
            for ecosystem in ("npm", "Maven", "PyPI")
        ]
        + [{"canonical_repository": "pool/repo-000", "ecosystem": "npm"}],
        pool_schema,
    )
    pool_manifest = tmp_path / "pool/manifest.json"
    _write_manifest(
        pool_manifest,
        [pool],
        key="outputs_sha256",
        extra={
            "source_id": "github-100k-sboms",
            "status": "COMPLETE",
            "unit": "unique_canonical_repository_ecosystem_pair",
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
        output_directory=tmp_path / name,
        run_id="synthetic-frontier",
        code_commit=CODE_COMMIT,
    )


def _historical(rows: list[dict[str, Any]], ecosystem: str) -> dict[str, Any]:
    matches = [
        row
        for row in rows
        if row["ecosystem"] == ecosystem and row["historical_design_point"]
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

    indeterminate_inputs = _fixture_inputs(
        tmp_path / "indeterminate", temporal_indeterminate=True
    )
    indeterminate_rows = pq.read_table(
        _build(tmp_path, indeterminate_inputs, "indeterminate-output").frontier_points
    ).to_pylist()
    npm_12 = [
        row
        for row in indeterminate_rows
        if row["ecosystem"] == "npm" and row["observation_window_months"] == 12
    ]
    assert {row["final_state"] for row in npm_12} == {
        FrontierState.INDETERMINATE.value
    }
    assert all(row["plausible_history_screen"] == "INDETERMINATE" for row in npm_12)

    unavailable_pool_rows = pq.read_table(
        _build(tmp_path, indeterminate_inputs, "no-pool-output", pool=False).frontier_points
    ).to_pylist()
    assert all(
        row["nominal_pool_screen"] == "INDETERMINATE"
        for row in unavailable_pool_rows
    )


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
        assert "source/unit/completeness" in str(error)
    else:
        raise AssertionError("incomplete nominal pool was accepted")


def test_frontier_outputs_are_byte_deterministic(tmp_path: Path) -> None:
    inputs = _fixture_inputs(tmp_path)
    first = _build(tmp_path, inputs, "output-a")
    second = _build(tmp_path, inputs, "output-b")
    assert first.output_sha256 == second.output_sha256
