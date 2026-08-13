"""Outcome-free enumeration of the frozen revised feasibility grid.

The module aggregates only measurement availability and numerical design
screens.  It never constructs treatment, remediation, or outcome variables.
Every predeclared specification is retained, and incomplete discovery or
indeterminate measurements cannot be collapsed to a failing screen.
"""

from __future__ import annotations

import hashlib
import itertools
import json
import math
import os
import re
from collections import Counter
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from tempfile import NamedTemporaryFile
from typing import Any, Final, cast

import pyarrow as pa  # type: ignore[import-untyped]
import pyarrow.parquet as pq  # type: ignore[import-untyped]
import yaml

from sbomtrail.io import atomic_write_text, sha256_file

ECOSYSTEMS: Final = ("npm", "Maven", "PyPI")
DIMENSIONS: Final = (
    "generation_signal_minimum",
    "plausible_history_minimum",
    "historical_dependency_coverage_minimum",
    "explicit_fixed_event_minimum",
    "nominal_pool_minimum",
    "nominal_pool_ratio_minimum",
    "observation_window_months",
    "advisory_source_rule",
)
EXPECTED_POINTS_PER_ECOSYSTEM: Final = 5_832
PAIR_REQUIRED: Final = frozenset(
    {
        "canonical_repository",
        "ecosystem",
        "window_months",
        "workflow_classification",
        "temporal_classification",
        "dependency_classification",
    }
)
ADVISORY_REQUIRED: Final = frozenset(
    {
        "advisory_source",
        "withdrawn",
        "ecosystem",
        "normalized_events_json",
    }
)
POOL_REQUIRED: Final = frozenset({"canonical_repository", "ecosystem"})
STATES: Final = frozenset({"POSITIVE", "NEGATIVE", "INDETERMINATE", "NOT_APPLICABLE"})
SOURCE_RULES: Final = {
    "osv_only": ("osv-bulk",),
    "ghad_only": ("github-advisory-database",),
    "dual_source": ("osv-bulk", "github-advisory-database"),
}
_SHA1: Final = re.compile(r"[0-9a-f]{40}\Z")
_SAFE_RUN_ID: Final = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}\Z")


class FrontierError(RuntimeError):
    """Raised when an input or the frozen frontier contract is invalid."""


class MetricStatus(StrEnum):
    AVAILABLE = "AVAILABLE"
    INDETERMINATE = "INDETERMINATE"
    NOT_APPLICABLE = "NOT_APPLICABLE"


class ScreenState(StrEnum):
    PASS = "PASS"
    FAIL = "FAIL"
    INDETERMINATE = "INDETERMINATE"
    NOT_APPLICABLE = "NOT_APPLICABLE"


class FrontierState(StrEnum):
    PASS = "ALL_NUMERIC_SCREENS_PASS"
    FAIL = "ONE_OR_MORE_NUMERIC_SCREENS_FAIL"
    INDETERMINATE = "INDETERMINATE_MEASUREMENT"
    INCOMPLETE_DISCOVERY = "INCOMPLETE_DISCOVERY"
    NOT_APPLICABLE = "NOT_APPLICABLE_STRUCTURAL_CONSTRUCT"


@dataclass(frozen=True)
class Metric:
    status: MetricStatus
    numerator: int | None
    denominator: int | None
    value: float | None
    unit: str
    reason_code: str
    source_sha256: str


@dataclass(frozen=True)
class FrontierContract:
    version: str
    dimensions: Mapping[str, tuple[object, ...]]
    historical: Mapping[str, object]
    comparison_pool_disclaimer: str


@dataclass(frozen=True)
class FrontierOutputs:
    frontier_points: Path
    stage_metrics: Path
    state_counts: Path
    dimension_transitions: Path
    manifest: Path
    output_sha256: Mapping[str, str]


FRONTIER_SCHEMA = pa.schema(
    [
        pa.field("run_id", pa.string(), nullable=False),
        pa.field("frontier_version", pa.string(), nullable=False),
        pa.field("scenario_id", pa.string(), nullable=False),
        pa.field("specification_index", pa.int32(), nullable=False),
        pa.field("ecosystem", pa.string(), nullable=False),
        pa.field("generation_signal_minimum", pa.int32(), nullable=False),
        pa.field("plausible_history_minimum", pa.int32(), nullable=False),
        pa.field("historical_dependency_coverage_minimum", pa.float64(), nullable=False),
        pa.field("explicit_fixed_event_minimum", pa.float64(), nullable=False),
        pa.field("nominal_pool_minimum", pa.int32(), nullable=False),
        pa.field("nominal_pool_ratio_minimum", pa.float64(), nullable=False),
        pa.field("observation_window_months", pa.int32(), nullable=False),
        pa.field("advisory_source_rule", pa.string(), nullable=False),
        pa.field("observed_generation_signal_count", pa.int64()),
        pa.field("generation_population_denominator", pa.int64()),
        pa.field("observed_plausible_history_count", pa.int64()),
        pa.field("plausible_history_denominator", pa.int64()),
        pa.field("observed_dependency_coverage", pa.float64()),
        pa.field("dependency_coverage_numerator", pa.int64()),
        pa.field("dependency_coverage_denominator", pa.int64()),
        pa.field("observed_osv_fixed_event_coverage", pa.float64()),
        pa.field("osv_fixed_event_numerator", pa.int64()),
        pa.field("osv_fixed_event_denominator", pa.int64()),
        pa.field("observed_ghad_fixed_event_coverage", pa.float64()),
        pa.field("ghad_fixed_event_numerator", pa.int64()),
        pa.field("ghad_fixed_event_denominator", pa.int64()),
        pa.field("observed_nominal_pool_count", pa.int64()),
        pa.field("nominal_pool_source_denominator", pa.int64()),
        pa.field("observed_nominal_pool_ratio", pa.float64()),
        pa.field("nominal_pool_ratio_denominator", pa.int64()),
        pa.field("generation_signal_screen", pa.string(), nullable=False),
        pa.field("plausible_history_screen", pa.string(), nullable=False),
        pa.field("historical_dependency_coverage_screen", pa.string(), nullable=False),
        pa.field("explicit_fixed_event_screen", pa.string(), nullable=False),
        pa.field("nominal_pool_screen", pa.string(), nullable=False),
        pa.field("nominal_pool_ratio_screen", pa.string(), nullable=False),
        pa.field("final_state", pa.string(), nullable=False),
        pa.field("failed_criteria_json", pa.string(), nullable=False),
        pa.field("indeterminate_criteria_json", pa.string(), nullable=False),
        pa.field("not_applicable_criteria_json", pa.string(), nullable=False),
        pa.field("historical_design_point", pa.bool_(), nullable=False),
        pa.field("discovery_status", pa.string(), nullable=False),
        pa.field("raw_pool_disclaimer", pa.string(), nullable=False),
        pa.field("outcome_data_used", pa.bool_(), nullable=False),
    ]
)

STAGE_SCHEMA = pa.schema(
    [
        pa.field("run_id", pa.string(), nullable=False),
        pa.field("ecosystem", pa.string(), nullable=False),
        pa.field("observation_window_months", pa.int32(), nullable=False),
        pa.field("metric", pa.string(), nullable=False),
        pa.field("measurement_status", pa.string(), nullable=False),
        pa.field("numerator", pa.int64()),
        pa.field("denominator", pa.int64()),
        pa.field("observed_value", pa.float64()),
        pa.field("unit", pa.string(), nullable=False),
        pa.field("reason_code", pa.string(), nullable=False),
        pa.field("source_artifact_sha256", pa.string(), nullable=False),
    ]
)

STATE_COUNT_SCHEMA = pa.schema(
    [
        pa.field("run_id", pa.string(), nullable=False),
        pa.field("ecosystem", pa.string(), nullable=False),
        pa.field("final_state", pa.string(), nullable=False),
        pa.field("specification_count", pa.int64(), nullable=False),
        pa.field("specification_denominator", pa.int64(), nullable=False),
    ]
)

TRANSITION_SCHEMA = pa.schema(
    [
        pa.field("run_id", pa.string(), nullable=False),
        pa.field("ecosystem", pa.string(), nullable=False),
        pa.field("dimension", pa.string(), nullable=False),
        pa.field("change_class", pa.string(), nullable=False),
        pa.field("from_value_json", pa.string(), nullable=False),
        pa.field("to_value_json", pa.string(), nullable=False),
        pa.field("from_state", pa.string(), nullable=False),
        pa.field("to_state", pa.string(), nullable=False),
        pa.field("paired_specification_count", pa.int64(), nullable=False),
    ]
)


def build_feasibility_frontier(
    *,
    frontier_config: Path,
    population_ledger: Path,
    population_manifest: Path,
    advisory_entries: Path,
    advisory_summary: Path,
    advisory_manifest: Path,
    discovery_diagnostic: Path,
    discovery_manifest: Path,
    output_directory: Path,
    run_id: str,
    code_commit: str,
    nominal_pool: Path | None = None,
    nominal_pool_manifest: Path | None = None,
) -> FrontierOutputs:
    """Enumerate and write all frozen outcome-free frontier specifications."""
    if not _SAFE_RUN_ID.fullmatch(run_id):
        raise FrontierError("run_id must be a safe bounded identifier")
    if not _SHA1.fullmatch(code_commit):
        raise FrontierError("code_commit must be a full lowercase Git SHA-1")
    contract = load_frontier_contract(frontier_config)
    source_hashes = {
        "population_ledger": _verify_manifest_output(
            population_manifest, population_ledger
        ),
        "advisory_entries": _verify_manifest_output(advisory_manifest, advisory_entries),
        "advisory_summary": _verify_manifest_output(advisory_manifest, advisory_summary),
        "discovery_diagnostic": _verify_manifest_output(
            discovery_manifest, discovery_diagnostic
        ),
    }
    discovery_status = _load_discovery_status(discovery_diagnostic)
    pair_rows = _load_population_rows(population_ledger, contract)
    advisory_metrics = _load_advisory_metrics(
        advisory_entries, advisory_summary, source_hashes["advisory_entries"]
    )
    pool_metrics, pool_provenance = _load_nominal_pool_metrics(
        nominal_pool=nominal_pool,
        nominal_pool_manifest=nominal_pool_manifest,
        candidate_repositories={str(row["canonical_repository"]) for row in pair_rows},
    )
    source_hashes.update(pool_provenance)
    metrics = _build_metrics(
        pair_rows=pair_rows,
        advisory_metrics=advisory_metrics,
        pool_metrics=pool_metrics,
        population_sha256=source_hashes["population_ledger"],
    )
    stage_rows = _stage_rows(run_id, metrics)
    point_rows = _frontier_rows(run_id, contract, metrics, discovery_status)
    state_rows = _state_count_rows(run_id, point_rows)
    transition_rows = _transition_rows(run_id, contract, point_rows)

    output_directory.mkdir(parents=True, exist_ok=True)
    tables = {
        "feasibility_frontier_points.parquet": pa.Table.from_pylist(
            point_rows, schema=FRONTIER_SCHEMA
        ),
        "feasibility_stage_metrics.parquet": pa.Table.from_pylist(
            stage_rows, schema=STAGE_SCHEMA
        ),
        "feasibility_state_counts.parquet": pa.Table.from_pylist(
            state_rows, schema=STATE_COUNT_SCHEMA
        ),
        "feasibility_dimension_transitions.parquet": pa.Table.from_pylist(
            transition_rows, schema=TRANSITION_SCHEMA
        ),
    }
    output_hashes: dict[str, str] = {}
    for filename, table in sorted(tables.items()):
        destination = output_directory / filename
        _write_parquet(table, destination)
        output_hashes[filename] = sha256_file(destination)
    manifest_payload = {
        "schema_version": 1,
        "run_id": run_id,
        "code_commit": code_commit,
        "frontier_version": contract.version,
        "construct_scope": "outcome_free_feasibility_measurement_only",
        "discovery_status": discovery_status,
        "grid": {
            "points_per_ecosystem": EXPECTED_POINTS_PER_ECOSYSTEM,
            "ecosystems": list(ECOSYSTEMS),
            "total_points": EXPECTED_POINTS_PER_ECOSYSTEM * len(ECOSYSTEMS),
            "retain_every_specification": True,
            "optimized_for_passing_result": False,
        },
        "comparison_pool_scope": contract.comparison_pool_disclaimer,
        "outcome_data_used": False,
        "inputs_sha256": {
            "frontier_config": sha256_file(frontier_config),
            **dict(sorted(source_hashes.items())),
        },
        "input_manifests_sha256": {
            "population": sha256_file(population_manifest),
            "advisory": sha256_file(advisory_manifest),
            "discovery": sha256_file(discovery_manifest),
            "nominal_pool": (
                sha256_file(nominal_pool_manifest)
                if nominal_pool_manifest is not None and nominal_pool_manifest.is_file()
                else None
            ),
        },
        "row_counts": {name: table.num_rows for name, table in sorted(tables.items())},
        "outputs_sha256": dict(sorted(output_hashes.items())),
    }
    manifest_path = output_directory / "feasibility_frontier_manifest.json"
    manifest_text = json.dumps(
        manifest_payload, ensure_ascii=False, indent=2, sort_keys=True
    ) + "\n"
    atomic_write_text(manifest_path, manifest_text)
    output_hashes[manifest_path.name] = hashlib.sha256(manifest_text.encode()).hexdigest()
    return FrontierOutputs(
        output_directory / "feasibility_frontier_points.parquet",
        output_directory / "feasibility_stage_metrics.parquet",
        output_directory / "feasibility_state_counts.parquet",
        output_directory / "feasibility_dimension_transitions.parquet",
        manifest_path,
        dict(sorted(output_hashes.items())),
    )


def load_frontier_contract(path: Path) -> FrontierContract:
    """Load and validate the exact frozen discrete-grid contract."""
    raw = _mapping(yaml.safe_load(path.read_text(encoding="utf-8")), "frontier config")
    if raw.get("enumeration") != "predeclared_discrete_grid":
        raise FrontierError("frontier enumeration is not predeclared_discrete_grid")
    if raw.get("retain_every_specification") is not True:
        raise FrontierError("frontier must retain every specification")
    if raw.get("optimize_for_passing_result") is not False:
        raise FrontierError("frontier optimization must be disabled")
    dimensions_raw = _mapping(raw.get("dimensions"), "dimensions")
    if tuple(dimensions_raw) != DIMENSIONS:
        raise FrontierError("frontier dimensions or their frozen order changed")
    dimensions: dict[str, tuple[object, ...]] = {}
    for name in DIMENSIONS:
        values = _sequence(dimensions_raw.get(name), f"dimensions.{name}")
        if not values or len(set(_canonical_json(value) for value in values)) != len(values):
            raise FrontierError(f"dimensions.{name} must contain unique values")
        dimensions[name] = tuple(values)
    if math.prod(len(values) for values in dimensions.values()) != EXPECTED_POINTS_PER_ECOSYSTEM:
        raise FrontierError("frozen frontier must contain exactly 5,832 points per ecosystem")
    if tuple(dimensions["observation_window_months"]) != (6, 12):
        raise FrontierError("unexpected observation windows")
    if set(dimensions["advisory_source_rule"]) != set(SOURCE_RULES):
        raise FrontierError("unexpected advisory source rules")
    historical = _mapping(raw.get("historical_design_point"), "historical_design_point")
    for name in DIMENSIONS:
        if historical.get(name) not in dimensions[name]:
            raise FrontierError(f"historical design value is outside grid: {name}")
    states = set(_sequence(raw.get("result_states"), "result_states"))
    if states != {state.value for state in FrontierState}:
        raise FrontierError("frontier result-state contract changed")
    disclaimer = raw.get("comparison_pool_rule")
    if not isinstance(disclaimer, str) or not disclaimer.strip():
        raise FrontierError("comparison_pool_rule is missing")
    version = raw.get("frontier_version")
    if not isinstance(version, str) or not version:
        raise FrontierError("frontier_version is missing")
    return FrontierContract(version, dimensions, historical, disclaimer.strip())


def _load_population_rows(
    path: Path, contract: FrontierContract
) -> list[dict[str, object]]:
    schema = pq.read_schema(path)
    missing = sorted(PAIR_REQUIRED - set(schema.names))
    if missing:
        raise FrontierError(f"population ledger lacks columns: {missing}")
    rows = cast(
        list[dict[str, object]], pq.read_table(path, columns=sorted(PAIR_REQUIRED)).to_pylist()
    )
    windows = set(cast(tuple[int, ...], contract.dimensions["observation_window_months"]))
    by_key: dict[tuple[str, str, int], dict[str, object]] = {}
    repositories: set[str] = set()
    for row in rows:
        repository = _repository(row.get("canonical_repository"))
        ecosystem = _ecosystem(row.get("ecosystem"))
        window = _integer(row.get("window_months"), "window_months")
        if window not in windows:
            raise FrontierError(f"population ledger has unexpected window: {window}")
        for field in (
            "workflow_classification",
            "temporal_classification",
            "dependency_classification",
        ):
            if row.get(field) not in STATES:
                raise FrontierError(f"population ledger has invalid {field}")
        row["canonical_repository"] = repository
        row["ecosystem"] = ecosystem
        row["window_months"] = window
        key = (repository, ecosystem, window)
        if key in by_key:
            raise FrontierError(f"duplicate population pair row: {key}")
        by_key[key] = row
        repositories.add(repository)
    expected = {
        (repository, ecosystem, window)
        for repository in repositories
        for ecosystem in ECOSYSTEMS
        for window in windows
    }
    if set(by_key) != expected:
        raise FrontierError("population ledger is not a complete repository/ecosystem/window grid")
    for repository in repositories:
        for ecosystem in ECOSYSTEMS:
            states = {
                str(by_key[(repository, ecosystem, window)]["workflow_classification"])
                for window in windows
            }
            if len(states) != 1:
                raise FrontierError("workflow classification changes across observation windows")
            for window in windows:
                row = by_key[(repository, ecosystem, window)]
                if (
                    row["workflow_classification"] == "POSITIVE"
                    and row["temporal_classification"] == "NOT_APPLICABLE"
                ):
                    raise FrontierError(
                        "positive workflow has a structurally inapplicable temporal state"
                    )
                if (
                    ecosystem != "Maven"
                    and row["temporal_classification"] == "POSITIVE"
                    and row["dependency_classification"] == "NOT_APPLICABLE"
                ):
                    raise FrontierError(
                        "applicable dependency construct was coerced to NOT_APPLICABLE"
                    )
            if ecosystem == "Maven":
                dependency = {
                    str(by_key[(repository, ecosystem, window)]["dependency_classification"])
                    for window in windows
                }
                if dependency & {"POSITIVE", "NEGATIVE"}:
                    raise FrontierError("Maven dependency construct was coerced to a boolean state")
    return [by_key[key] for key in sorted(by_key)]


def _load_advisory_metrics(
    entries_path: Path, summary_path: Path, source_sha256: str
) -> Mapping[tuple[str, str], Metric]:
    schema = pq.read_schema(entries_path)
    missing = sorted(ADVISORY_REQUIRED - set(schema.names))
    if missing:
        raise FrontierError(f"advisory entries lack columns: {missing}")
    rows = pq.read_table(entries_path, columns=sorted(ADVISORY_REQUIRED)).to_pylist()
    counts: Counter[tuple[str, str]] = Counter()
    fixed: Counter[tuple[str, str]] = Counter()
    for row in rows:
        source = row.get("advisory_source")
        if source not in {item for values in SOURCE_RULES.values() for item in values}:
            raise FrontierError(f"unexpected advisory source: {source!r}")
        ecosystem = _ecosystem(row.get("ecosystem"))
        withdrawn = row.get("withdrawn")
        if not isinstance(withdrawn, bool):
            raise FrontierError("advisory withdrawn state must be boolean")
        if withdrawn:
            continue
        key = (cast(str, source), ecosystem)
        counts[key] += 1
        if _has_fixed_event(row.get("normalized_events_json")):
            fixed[key] += 1
    summary = pq.read_table(summary_path).to_pylist()
    summarized: Counter[str] = Counter()
    for row in summary:
        source = row.get("source")
        normalized = row.get("normalized_entries")
        if not isinstance(source, str) or not isinstance(normalized, int):
            raise FrontierError("advisory summary has invalid source counts")
        summarized[source] += normalized
    observed: Counter[str] = Counter(
        {
            source: sum(
                value for (item, _ecosystem), value in counts.items() if item == source
            )
            for source in summarized
        }
    )
    if summarized != observed:
        raise FrontierError("advisory entries do not reconcile with source summary")
    metrics: dict[tuple[str, str], Metric] = {}
    for source in ("osv-bulk", "github-advisory-database"):
        for ecosystem in ECOSYSTEMS:
            denominator = counts[(source, ecosystem)]
            numerator = fixed[(source, ecosystem)]
            metrics[(source, ecosystem)] = (
                Metric(
                    MetricStatus.AVAILABLE,
                    numerator,
                    denominator,
                    numerator / denominator,
                    "proportion_of_nonwithdrawn_affected_entries",
                    "COMPLETE_SOURCE_LOCAL_AFFECTED_ENTRIES",
                    source_sha256,
                )
                if denominator
                else Metric(
                    MetricStatus.INDETERMINATE,
                    0,
                    0,
                    None,
                    "proportion_of_nonwithdrawn_affected_entries",
                    "ZERO_AFFECTED_ENTRY_DENOMINATOR",
                    source_sha256,
                )
            )
    return metrics


def _load_nominal_pool_metrics(
    *,
    nominal_pool: Path | None,
    nominal_pool_manifest: Path | None,
    candidate_repositories: set[str],
) -> tuple[Mapping[str, Metric], Mapping[str, str]]:
    if nominal_pool is None and nominal_pool_manifest is None:
        return (
            {
                ecosystem: Metric(
                    MetricStatus.INDETERMINATE,
                    None,
                    None,
                    None,
                    "unique_repository_ecosystem_pair_count",
                    "EXACT_NOMINAL_POOL_PAIR_TABLE_NOT_AVAILABLE",
                    "UNAVAILABLE",
                )
                for ecosystem in ECOSYSTEMS
            },
            {"nominal_pool": "UNAVAILABLE"},
        )
    if nominal_pool is None or nominal_pool_manifest is None:
        raise FrontierError("nominal pool table and manifest must be supplied together")
    source_hash = _verify_manifest_output(nominal_pool_manifest, nominal_pool)
    pool_manifest = _mapping(
        json.loads(nominal_pool_manifest.read_text(encoding="utf-8")),
        "nominal pool manifest",
    )
    required_contract = {
        "source_id": "github-100k-sboms",
        "status": "COMPLETE",
        "unit": "unique_canonical_repository_ecosystem_pair",
    }
    mismatched_contract = sorted(
        key for key, value in required_contract.items() if pool_manifest.get(key) != value
    )
    if mismatched_contract:
        raise FrontierError(
            "nominal pool manifest does not authenticate the frozen source/unit/completeness "
            f"contract: {mismatched_contract}"
        )
    schema = pq.read_schema(nominal_pool)
    missing = sorted(POOL_REQUIRED - set(schema.names))
    if missing:
        raise FrontierError(f"nominal pool table lacks exact pair columns: {missing}")
    pairs: set[tuple[str, str]] = set()
    source_pairs: set[tuple[str, str]] = set()
    for row in pq.read_table(nominal_pool, columns=sorted(POOL_REQUIRED)).to_pylist():
        repository = _repository(row.get("canonical_repository"))
        ecosystem = _ecosystem(row.get("ecosystem"))
        source_pairs.add((repository, ecosystem))
        if repository not in candidate_repositories:
            pairs.add((repository, ecosystem))
    metrics = {
        ecosystem: Metric(
            MetricStatus.AVAILABLE,
            sum(item_ecosystem == ecosystem for _, item_ecosystem in pairs),
            sum(item_ecosystem == ecosystem for _, item_ecosystem in source_pairs),
            float(sum(item_ecosystem == ecosystem for _, item_ecosystem in pairs)),
            "unique_canonical_noncandidate_repository_ecosystem_pairs",
            "COMPLETE_EXACT_PAIR_TABLE_WITH_CANDIDATE_IDENTITIES_EXCLUDED",
            source_hash,
        )
        for ecosystem in ECOSYSTEMS
    }
    return metrics, {"nominal_pool": source_hash}


def _build_metrics(
    *,
    pair_rows: Sequence[Mapping[str, object]],
    advisory_metrics: Mapping[tuple[str, str], Metric],
    pool_metrics: Mapping[str, Metric],
    population_sha256: str,
) -> Mapping[tuple[str, int, str], Metric]:
    metrics: dict[tuple[str, int, str], Metric] = {}
    for ecosystem in ECOSYSTEMS:
        ecosystem_rows = [row for row in pair_rows if row["ecosystem"] == ecosystem]
        for window in (6, 12):
            rows = [row for row in ecosystem_rows if row["window_months"] == window]
            workflow_unknown = sum(
                row["workflow_classification"] == "INDETERMINATE" for row in rows
            )
            generation = sum(row["workflow_classification"] == "POSITIVE" for row in rows)
            generation_metric = Metric(
                MetricStatus.INDETERMINATE if workflow_unknown else MetricStatus.AVAILABLE,
                generation,
                len(rows),
                None if workflow_unknown else float(generation),
                "unique_positive_generation_workflow_pairs",
                "WORKFLOW_CLASSIFICATION_INDETERMINATE"
                if workflow_unknown
                else "COMPLETE_WORKFLOW_CLASSIFICATIONS",
                population_sha256,
            )
            positive_rows = [row for row in rows if row["workflow_classification"] == "POSITIVE"]
            temporal_unknown = sum(
                row["temporal_classification"] == "INDETERMINATE" for row in positive_rows
            )
            temporal_positive = sum(
                row["temporal_classification"] == "POSITIVE" for row in positive_rows
            )
            temporal_indeterminate = workflow_unknown > 0 or temporal_unknown > 0
            temporal_metric = Metric(
                MetricStatus.INDETERMINATE
                if temporal_indeterminate
                else MetricStatus.AVAILABLE,
                temporal_positive,
                generation,
                None if temporal_indeterminate else float(temporal_positive),
                "unique_positive_temporally_observable_pairs",
                "UPSTREAM_OR_TEMPORAL_CLASSIFICATION_INDETERMINATE"
                if temporal_indeterminate
                else "COMPLETE_TEMPORAL_CLASSIFICATIONS_FOR_POSITIVE_SIGNALS",
                population_sha256,
            )
            temporal_rows = [
                row
                for row in positive_rows
                if row["temporal_classification"] == "POSITIVE"
            ]
            if ecosystem == "Maven":
                dependency_metric = Metric(
                    MetricStatus.NOT_APPLICABLE,
                    None,
                    None,
                    None,
                    "structurally_absent_dependency_lock_construct",
                    "MAVEN_DEPENDENCY_LOCK_CONSTRUCT_NOT_APPLICABLE",
                    population_sha256,
                )
            else:
                dependency_unknown = sum(
                    row["dependency_classification"] == "INDETERMINATE"
                    for row in temporal_rows
                )
                dependency_positive = sum(
                    row["dependency_classification"] == "POSITIVE"
                    for row in temporal_rows
                )
                dependency_indeterminate = temporal_indeterminate or dependency_unknown > 0
                denominator = len(temporal_rows)
                dependency_metric = Metric(
                    MetricStatus.INDETERMINATE
                    if dependency_indeterminate or denominator == 0
                    else MetricStatus.AVAILABLE,
                    dependency_positive,
                    denominator,
                    (
                        None
                        if dependency_indeterminate or denominator == 0
                        else dependency_positive / denominator
                    ),
                    "proportion_of_temporally_observable_applicable_pairs",
                    (
                        "UPSTREAM_OR_DEPENDENCY_CLASSIFICATION_INDETERMINATE"
                        if dependency_indeterminate
                        else "ZERO_TEMPORALLY_OBSERVABLE_DENOMINATOR"
                        if denominator == 0
                        else "COMPLETE_APPLICABLE_DEPENDENCY_CLASSIFICATIONS"
                    ),
                    population_sha256,
                )
            pool = pool_metrics[ecosystem]
            ratio = (
                Metric(
                    MetricStatus.INDETERMINATE,
                    pool.numerator,
                    generation,
                    None,
                    "nominal_pool_pairs_per_positive_generation_signal_pair",
                    "POOL_OR_GENERATION_DENOMINATOR_INDETERMINATE",
                    pool.source_sha256,
                )
                if pool.status is not MetricStatus.AVAILABLE
                or generation_metric.status is not MetricStatus.AVAILABLE
                or generation == 0
                else Metric(
                    MetricStatus.AVAILABLE,
                    pool.numerator,
                    generation,
                    cast(int, pool.numerator) / generation,
                    "nominal_pool_pairs_per_positive_generation_signal_pair",
                    "EXACT_RAW_POOL_RATIO",
                    pool.source_sha256,
                )
            )
            for name, metric in (
                ("generation_signal_count", generation_metric),
                ("plausible_history_count", temporal_metric),
                ("historical_dependency_coverage", dependency_metric),
                ("explicit_fixed_event_coverage_osv", advisory_metrics[("osv-bulk", ecosystem)]),
                (
                    "explicit_fixed_event_coverage_ghad",
                    advisory_metrics[("github-advisory-database", ecosystem)],
                ),
                ("nominal_pool_count", pool),
                ("nominal_pool_ratio", ratio),
            ):
                metrics[(ecosystem, window, name)] = metric
    return metrics


def _frontier_rows(
    run_id: str,
    contract: FrontierContract,
    metrics: Mapping[tuple[str, int, str], Metric],
    discovery_status: str,
) -> list[dict[str, object]]:
    combinations = list(itertools.product(*(contract.dimensions[name] for name in DIMENSIONS)))
    rows: list[dict[str, object]] = []
    for ecosystem in ECOSYSTEMS:
        for index, combination in enumerate(combinations, start=1):
            spec = dict(zip(DIMENSIONS, combination, strict=True))
            window = cast(int, spec["observation_window_months"])
            generation = metrics[(ecosystem, window, "generation_signal_count")]
            temporal = metrics[(ecosystem, window, "plausible_history_count")]
            dependency = metrics[(ecosystem, window, "historical_dependency_coverage")]
            osv = metrics[(ecosystem, window, "explicit_fixed_event_coverage_osv")]
            ghad = metrics[(ecosystem, window, "explicit_fixed_event_coverage_ghad")]
            pool = metrics[(ecosystem, window, "nominal_pool_count")]
            ratio = metrics[(ecosystem, window, "nominal_pool_ratio")]
            screens = {
                "generation_signal": _minimum_screen(
                    generation, float(cast(int, spec["generation_signal_minimum"]))
                ),
                "plausible_history": _minimum_screen(
                    temporal, float(cast(int, spec["plausible_history_minimum"]))
                ),
                "historical_dependency_coverage": _minimum_screen(
                    dependency,
                    cast(float, spec["historical_dependency_coverage_minimum"]),
                ),
                "explicit_fixed_event": _advisory_screen(
                    cast(str, spec["advisory_source_rule"]),
                    cast(float, spec["explicit_fixed_event_minimum"]),
                    osv,
                    ghad,
                ),
                "nominal_pool": _minimum_screen(
                    pool, float(cast(int, spec["nominal_pool_minimum"]))
                ),
                "nominal_pool_ratio": _minimum_screen(
                    ratio, float(cast(int, spec["nominal_pool_ratio_minimum"]))
                ),
            }
            final_state = _final_state(discovery_status, tuple(screens.values()))
            failed = sorted(name for name, state in screens.items() if state is ScreenState.FAIL)
            indeterminate = sorted(
                name for name, state in screens.items() if state is ScreenState.INDETERMINATE
            )
            not_applicable = sorted(
                name for name, state in screens.items() if state is ScreenState.NOT_APPLICABLE
            )
            rows.append(
                {
                    "run_id": run_id,
                    "frontier_version": contract.version,
                    "scenario_id": f"{ecosystem.lower()}-{index:05d}",
                    "specification_index": index,
                    "ecosystem": ecosystem,
                    **spec,
                    "observed_generation_signal_count": _observed_int(generation),
                    "generation_population_denominator": generation.denominator,
                    "observed_plausible_history_count": _observed_int(temporal),
                    "plausible_history_denominator": temporal.denominator,
                    "observed_dependency_coverage": dependency.value,
                    "dependency_coverage_numerator": dependency.numerator,
                    "dependency_coverage_denominator": dependency.denominator,
                    "observed_osv_fixed_event_coverage": osv.value,
                    "osv_fixed_event_numerator": osv.numerator,
                    "osv_fixed_event_denominator": osv.denominator,
                    "observed_ghad_fixed_event_coverage": ghad.value,
                    "ghad_fixed_event_numerator": ghad.numerator,
                    "ghad_fixed_event_denominator": ghad.denominator,
                    "observed_nominal_pool_count": _observed_int(pool),
                    "nominal_pool_source_denominator": pool.denominator,
                    "observed_nominal_pool_ratio": ratio.value,
                    "nominal_pool_ratio_denominator": ratio.denominator,
                    "generation_signal_screen": screens["generation_signal"].value,
                    "plausible_history_screen": screens["plausible_history"].value,
                    "historical_dependency_coverage_screen": screens[
                        "historical_dependency_coverage"
                    ].value,
                    "explicit_fixed_event_screen": screens["explicit_fixed_event"].value,
                    "nominal_pool_screen": screens["nominal_pool"].value,
                    "nominal_pool_ratio_screen": screens["nominal_pool_ratio"].value,
                    "final_state": final_state.value,
                    "failed_criteria_json": _canonical_json(failed),
                    "indeterminate_criteria_json": _canonical_json(indeterminate),
                    "not_applicable_criteria_json": _canonical_json(not_applicable),
                    "historical_design_point": all(
                        spec[name] == contract.historical[name] for name in DIMENSIONS
                    ),
                    "discovery_status": discovery_status,
                    "raw_pool_disclaimer": contract.comparison_pool_disclaimer,
                    "outcome_data_used": False,
                }
            )
    return rows


def _stage_rows(
    run_id: str, metrics: Mapping[tuple[str, int, str], Metric]
) -> list[dict[str, object]]:
    return [
        {
            "run_id": run_id,
            "ecosystem": ecosystem,
            "observation_window_months": window,
            "metric": name,
            "measurement_status": metric.status.value,
            "numerator": metric.numerator,
            "denominator": metric.denominator,
            "observed_value": metric.value,
            "unit": metric.unit,
            "reason_code": metric.reason_code,
            "source_artifact_sha256": metric.source_sha256,
        }
        for (ecosystem, window, name), metric in sorted(
            metrics.items(), key=lambda item: (ECOSYSTEMS.index(item[0][0]), item[0][1], item[0][2])
        )
    ]


def _state_count_rows(
    run_id: str, rows: Sequence[Mapping[str, object]]
) -> list[dict[str, object]]:
    counts = Counter((str(row["ecosystem"]), str(row["final_state"])) for row in rows)
    return [
        {
            "run_id": run_id,
            "ecosystem": ecosystem,
            "final_state": state.value,
            "specification_count": counts[(ecosystem, state.value)],
            "specification_denominator": EXPECTED_POINTS_PER_ECOSYSTEM,
        }
        for ecosystem in ECOSYSTEMS
        for state in FrontierState
    ]


def _transition_rows(
    run_id: str,
    contract: FrontierContract,
    rows: Sequence[Mapping[str, object]],
) -> list[dict[str, object]]:
    lookup = {
        (
            str(row["ecosystem"]),
            *(row[name] for name in DIMENSIONS),
        ): str(row["final_state"])
        for row in rows
    }
    output: list[dict[str, object]] = []
    for ecosystem in ECOSYSTEMS:
        for position, dimension in enumerate(DIMENSIONS):
            values = contract.dimensions[dimension]
            other_names = tuple(name for name in DIMENSIONS if name != dimension)
            other_products = itertools.product(
                *(contract.dimensions[name] for name in other_names)
            )
            contexts = list(other_products)
            change_class = (
                "ADVISORY_CONSTRUCT_CHANGE"
                if dimension == "advisory_source_rule"
                else "OBSERVATION_WINDOW_CHANGE"
                if dimension == "observation_window_months"
                else "NUMERIC_THRESHOLD_CHANGE"
            )
            comparison_levels = (
                tuple((0, level) for level in range(1, len(values)))
                if dimension == "advisory_source_rule"
                else tuple((level, level + 1) for level in range(len(values) - 1))
            )
            for left_level, right_level in comparison_levels:
                transition_counts: Counter[tuple[str, str]] = Counter()
                for context in contexts:
                    base = dict(zip(other_names, context, strict=True))
                    left = tuple(
                        values[left_level] if index == position else base[name]
                        for index, name in enumerate(DIMENSIONS)
                    )
                    right = tuple(
                        values[right_level] if index == position else base[name]
                        for index, name in enumerate(DIMENSIONS)
                    )
                    transition = (
                        lookup[(ecosystem, *left)],
                        lookup[(ecosystem, *right)],
                    )
                    transition_counts[transition] += 1
                for (from_state, to_state), count in sorted(transition_counts.items()):
                    output.append(
                        {
                            "run_id": run_id,
                            "ecosystem": ecosystem,
                            "dimension": dimension,
                            "change_class": change_class,
                            "from_value_json": _canonical_json(values[left_level]),
                            "to_value_json": _canonical_json(values[right_level]),
                            "from_state": from_state,
                            "to_state": to_state,
                            "paired_specification_count": count,
                        }
                    )
    return output


def _minimum_screen(metric: Metric, threshold: float) -> ScreenState:
    if metric.status is MetricStatus.INDETERMINATE:
        return ScreenState.INDETERMINATE
    if metric.status is MetricStatus.NOT_APPLICABLE:
        return ScreenState.NOT_APPLICABLE
    if metric.value is None:
        raise FrontierError("available metric lacks an observed value")
    return ScreenState.PASS if metric.value >= threshold else ScreenState.FAIL


def _advisory_screen(rule: str, threshold: float, osv: Metric, ghad: Metric) -> ScreenState:
    sources = SOURCE_RULES.get(rule)
    if sources is None:
        raise FrontierError(f"unknown advisory source rule: {rule}")
    selected = {"osv-bulk": osv, "github-advisory-database": ghad}
    screens = tuple(_minimum_screen(selected[source], threshold) for source in sources)
    if ScreenState.INDETERMINATE in screens:
        return ScreenState.INDETERMINATE
    return (
        ScreenState.PASS
        if all(item is ScreenState.PASS for item in screens)
        else ScreenState.FAIL
    )


def _final_state(discovery_status: str, screens: Sequence[ScreenState]) -> FrontierState:
    if discovery_status != "COMPLETE":
        return FrontierState.INCOMPLETE_DISCOVERY
    if ScreenState.INDETERMINATE in screens:
        return FrontierState.INDETERMINATE
    if ScreenState.NOT_APPLICABLE in screens:
        return FrontierState.NOT_APPLICABLE
    if ScreenState.FAIL in screens:
        return FrontierState.FAIL
    return FrontierState.PASS


def _load_discovery_status(path: Path) -> str:
    raw = _mapping(json.loads(path.read_text(encoding="utf-8")), "discovery diagnostic")
    status = raw.get("status")
    if status == "COMPLETE" and raw.get("candidate_outputs_authorized") is True:
        return "COMPLETE"
    return "INCOMPLETE"


def _verify_manifest_output(manifest_path: Path, artifact_path: Path) -> str:
    if not manifest_path.is_file() or not artifact_path.is_file():
        raise FrontierError(f"required input or manifest is missing: {artifact_path}")
    manifest = _mapping(json.loads(manifest_path.read_text(encoding="utf-8")), "manifest")
    outputs_raw = manifest.get("outputs_sha256", manifest.get("outputs"))
    outputs = _mapping(outputs_raw, "manifest outputs")
    expected = outputs.get(artifact_path.name)
    observed = sha256_file(artifact_path)
    if expected != observed:
        raise FrontierError(f"input hash is not authenticated by manifest: {artifact_path.name}")
    return observed


def _has_fixed_event(value: object) -> bool:
    if not isinstance(value, str):
        raise FrontierError("normalized_events_json must be a string")
    try:
        payload = _mapping(json.loads(value), "normalized advisory events")
        ranges = _sequence(payload.get("ranges"), "normalized advisory ranges")
        for range_payload in ranges:
            range_mapping = _mapping(range_payload, "normalized advisory range")
            for event in _sequence(range_mapping.get("events"), "normalized range events"):
                event_mapping = _mapping(event, "normalized advisory event")
                fixed = event_mapping.get("fixed")
                if isinstance(fixed, str) and fixed:
                    return True
        return False
    except (json.JSONDecodeError, TypeError) as error:
        raise FrontierError("invalid normalized advisory events") from error


def _observed_int(metric: Metric) -> int | None:
    return metric.numerator if metric.status is MetricStatus.AVAILABLE else None


def _write_parquet(table: pa.Table, destination: Path) -> None:
    destination.parent.mkdir(parents=True, exist_ok=True)
    temporary: Path | None = None
    try:
        with NamedTemporaryFile(dir=destination.parent, suffix=".parquet", delete=False) as file:
            temporary = Path(file.name)
        pq.write_table(
            table,
            temporary,
            compression="zstd",
            use_dictionary=False,
            write_statistics=True,
            data_page_version="1.0",
            version="2.6",
        )
        os.replace(temporary, destination)
        destination.chmod(0o644)
        temporary = None
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


def _mapping(value: object, location: str) -> Mapping[str, Any]:
    if not isinstance(value, Mapping) or not all(isinstance(key, str) for key in value):
        raise FrontierError(f"{location} must be a string-keyed mapping")
    return cast(Mapping[str, Any], value)


def _sequence(value: object, location: str) -> Sequence[Any]:
    if not isinstance(value, Sequence) or isinstance(value, (str, bytes)):
        raise FrontierError(f"{location} must be a sequence")
    return value


def _integer(value: object, location: str) -> int:
    if not isinstance(value, int) or isinstance(value, bool):
        raise FrontierError(f"{location} must be an integer")
    return value


def _ecosystem(value: object) -> str:
    if value not in ECOSYSTEMS:
        raise FrontierError(f"unsupported ecosystem: {value!r}")
    return value


def _repository(value: object) -> str:
    if not isinstance(value, str) or value != value.strip().lower() or value.count("/") != 1:
        raise FrontierError(f"canonical repository is invalid: {value!r}")
    owner, name = value.split("/", 1)
    if not owner or not name:
        raise FrontierError(f"canonical repository is invalid: {value!r}")
    return value


def _canonical_json(value: object) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
