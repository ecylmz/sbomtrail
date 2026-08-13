"""Frozen-human-compatible lock-history replay without reading outcome data.

The default runner measures the 36-case frozen target but never reads human
classification columns. Comparing measurements with frozen labels is a separate,
explicit operation performed only after implementation validation.
"""

from __future__ import annotations

import hashlib
import json
import os
from dataclasses import asdict, dataclass
from datetime import UTC, date, datetime
from enum import StrEnum
from pathlib import Path
from tempfile import NamedTemporaryFile
from typing import Any, cast

import pyarrow as pa  # type: ignore[import-untyped]
import pyarrow.parquet as pq  # type: ignore[import-untyped]

from sbomtrail.config import load_yaml_mapping
from sbomtrail.io import sha256_file
from sbomtrail.revision.dependency_history import (
    DependencyEvidenceMode,
    EcosystemPathSpec,
    PathFamily,
    assess_dependency_evidence,
    scan_project_history_dag_compatibility,
)
from sbomtrail.revision.local_git import scan_default_tip_ancestry
from sbomtrail.revision.temporal import EvidenceClassification, shift_utc_calendar_months


class BenchmarkContractError(ValueError):
    """Raised when a frozen input or benchmark rule does not match its contract."""


class CaseMappingStatus(StrEnum):
    READY = "READY"
    FROZEN_API_EVIDENCE = "FROZEN_API_EVIDENCE"
    EVIDENCE_RECORD_UNAVAILABLE = "EVIDENCE_RECORD_UNAVAILABLE"
    MIRROR_UNAVAILABLE = "MIRROR_UNAVAILABLE"
    PINNED_TIP_UNAVAILABLE = "PINNED_TIP_UNAVAILABLE"
    METADATA_CONFLICT = "METADATA_CONFLICT"


class CaseComparisonStatus(StrEnum):
    MATCH = "MATCH"
    MISMATCH = "MISMATCH"
    EXPECTED_UNKNOWN = "EXPECTED_UNKNOWN"
    MEASUREMENT_INDETERMINATE = "MEASUREMENT_INDETERMINATE"


@dataclass(frozen=True)
class VerifiedInput:
    input_id: str
    path: Path
    sha256: str


@dataclass(frozen=True)
class BenchmarkContract:
    config_path: Path
    inputs: dict[str, VerifiedInput]
    expected_case_count: int
    window_months: int


@dataclass(frozen=True)
class MappedBenchmarkCase:
    case_id: str
    canonical_repository: str
    ecosystem: str
    introduction_proxy_date: date
    mapping_status: CaseMappingStatus
    evidence_record_path: Path | None
    evidence_record_sha256: str | None
    mirror_path: Path | None
    pinned_tip: str | None
    mapping_reason: str
    frozen_api_classification: str | None = None


@dataclass(frozen=True)
class BenchmarkReplayRow:
    case_id: str
    canonical_repository: str
    ecosystem: str
    introduction_proxy_date: date
    window_months: int
    mapping_status: str
    evidence_record_path: str | None
    evidence_record_sha256: str | None
    mirror_path: str | None
    pinned_tip: str | None
    history_complete: bool
    project_history_complete: bool
    first_parent_state_count: int
    classification: str
    reason_code: str
    pre_boundary: date
    pre_commit: str | None
    pre_committer_date: date | None
    pre_project_directory: str | None
    pre_manifest_path: str | None
    pre_dependency_path: str | None
    dependency_family: str | None


@dataclass(frozen=True)
class BenchmarkCoverage:
    expected_cases: int
    emitted_cases: int
    ready_cases: int
    frozen_api_evidence_cases: int
    mapped_evidence_cases: int
    complete_history_cases: int
    positive_cases: int
    negative_cases: int
    indeterminate_cases: int


@dataclass(frozen=True)
class BenchmarkCaseDiff:
    case_id: str
    expected_human_classification: str | None
    observed_classification: str
    comparison_status: str
    observed_reason_code: str


@dataclass(frozen=True)
class BenchmarkGateResult:
    original_positive_human_positive_recovered: int
    original_negative_human_positive_recovered: int
    human_negative_classified_positive: int
    human_negative_classified_negative: int
    human_unknown_classified_positive: int
    human_unknown_classified_negative: int
    human_unknown_indeterminate: int
    assessable_match_count: int
    assessable_case_count: int
    passed: bool


REPLAY_SCHEMA = pa.schema(
    [
        pa.field("case_id", pa.string(), nullable=False),
        pa.field("canonical_repository", pa.string(), nullable=False),
        pa.field("ecosystem", pa.string(), nullable=False),
        pa.field("introduction_proxy_date", pa.date32(), nullable=False),
        pa.field("window_months", pa.int16(), nullable=False),
        pa.field("mapping_status", pa.string(), nullable=False),
        pa.field("evidence_record_path", pa.string()),
        pa.field("evidence_record_sha256", pa.string()),
        pa.field("mirror_path", pa.string()),
        pa.field("pinned_tip", pa.string()),
        pa.field("history_complete", pa.bool_(), nullable=False),
        pa.field("project_history_complete", pa.bool_(), nullable=False),
        pa.field("first_parent_state_count", pa.int64(), nullable=False),
        pa.field("classification", pa.string(), nullable=False),
        pa.field("reason_code", pa.string(), nullable=False),
        pa.field("pre_boundary", pa.date32(), nullable=False),
        pa.field("pre_commit", pa.string()),
        pa.field("pre_committer_date", pa.date32()),
        pa.field("pre_project_directory", pa.string()),
        pa.field("pre_manifest_path", pa.string()),
        pa.field("pre_dependency_path", pa.string()),
        pa.field("dependency_family", pa.string()),
    ]
)

CASE_DIFF_SCHEMA = pa.schema(
    [
        pa.field("case_id", pa.string(), nullable=False),
        pa.field("expected_human_classification", pa.string()),
        pa.field("observed_classification", pa.string(), nullable=False),
        pa.field("comparison_status", pa.string(), nullable=False),
        pa.field("observed_reason_code", pa.string(), nullable=False),
    ]
)


FROZEN_BENCHMARK_PATH_SPECS: dict[str, EcosystemPathSpec] = {
    "npm": EcosystemPathSpec(
        ecosystem="npm",
        manifest_basenames=("package.json",),
        resolved_families=(
            PathFamily("npm_package_lock", ("package-lock.json", "npm-shrinkwrap.json")),
        ),
    ),
    "Maven": EcosystemPathSpec(
        ecosystem="Maven",
        manifest_basenames=("pom.xml",),
        resolved_families=(),
    ),
    "PyPI": EcosystemPathSpec(
        ecosystem="PyPI",
        manifest_basenames=("pyproject.toml", "setup.py", "setup.cfg", "Pipfile"),
        resolved_families=(
            PathFamily("poetry_lock", ("poetry.lock",)),
            PathFamily("pdm_lock", ("pdm.lock",)),
            PathFamily("uv_lock", ("uv.lock",)),
            PathFamily("pipenv_lock", ("Pipfile.lock",)),
        ),
    ),
}


def _as_mapping(value: object, field: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise BenchmarkContractError(f"{field} must be a mapping")
    return cast(dict[str, Any], value)


def _as_list(value: object, field: str) -> list[Any]:
    if not isinstance(value, list):
        raise BenchmarkContractError(f"{field} must be a list")
    return value


def _required_string(mapping: dict[str, Any], key: str) -> str:
    value = mapping.get(key)
    if not isinstance(value, str) or not value:
        raise BenchmarkContractError(f"{key} must be a nonempty string")
    return value


def load_and_verify_benchmark_contract(
    repository_root: Path,
    config_path: Path,
) -> BenchmarkContract:
    """Load the frozen contract and fail closed on every declared hash mismatch."""
    repository_root = repository_root.resolve()
    config_path = config_path.resolve()
    config = load_yaml_mapping(config_path)
    if config.get("new_human_coding_permitted") is not False:
        raise BenchmarkContractError("new_human_coding_permitted must remain false")
    if config.get("label_tuning_permitted") is not False:
        raise BenchmarkContractError("label_tuning_permitted must remain false")

    inputs: dict[str, VerifiedInput] = {}
    for raw_input in _as_list(config.get("inputs"), "inputs"):
        item = _as_mapping(raw_input, "inputs[]")
        input_id = _required_string(item, "id")
        relative_path = Path(_required_string(item, "path"))
        expected_hash = _required_string(item, "sha256")
        resolved_path = (repository_root / relative_path).resolve()
        try:
            resolved_path.relative_to(repository_root)
        except ValueError as error:
            raise BenchmarkContractError(
                f"Input escapes repository root: {relative_path}"
            ) from error
        if not resolved_path.is_file():
            raise BenchmarkContractError(f"Frozen input is missing: {relative_path}")
        actual_hash = sha256_file(resolved_path)
        if actual_hash != expected_hash:
            raise BenchmarkContractError(
                f"Frozen input hash mismatch for {input_id}: {actual_hash} != {expected_hash}"
            )
        if input_id in inputs:
            raise BenchmarkContractError(f"Duplicate frozen input id: {input_id}")
        inputs[input_id] = VerifiedInput(input_id, resolved_path, actual_hash)

    replay = _as_mapping(
        config.get("benchmark_compatible_lock_replay"),
        "benchmark_compatible_lock_replay",
    )
    if replay.get("construct") != "historical_pre_dependency_evidence":
        raise BenchmarkContractError("Benchmark construct must remain historical pre evidence")
    window_months = replay.get("window_months")
    if not isinstance(window_months, int) or isinstance(window_months, bool) or window_months <= 0:
        raise BenchmarkContractError("window_months must be a positive integer")
    expected_case_count = sum(
        int(_as_mapping(item, "lock_strata[]").get("expected_cases", 0))
        for item in _as_list(config.get("lock_strata"), "lock_strata")
    )
    if expected_case_count <= 0:
        raise BenchmarkContractError("Frozen lock strata contain no cases")
    return BenchmarkContract(config_path, inputs, expected_case_count, window_months)


def _date_value(value: object, field: str) -> date:
    if isinstance(value, datetime):
        return value.date()
    if isinstance(value, date):
        return value
    if isinstance(value, str):
        return date.fromisoformat(value)
    raise BenchmarkContractError(f"Invalid {field}: {value!r}")


def _input(contract: BenchmarkContract, input_id: str) -> Path:
    try:
        return contract.inputs[input_id].path
    except KeyError as error:
        raise BenchmarkContractError(f"Required frozen input is undeclared: {input_id}") from error


def load_benchmark_case_index(
    repository_root: Path,
    contract: BenchmarkContract,
    *,
    evidence_directory: Path | None = None,
) -> tuple[MappedBenchmarkCase, ...]:
    """Map the frozen 36 IDs without loading any human classification column."""
    case_table = pq.read_table(
        _input(contract, "combined_lock_results"),
        columns=["case_id", "ecosystem"],
    )
    metadata_table = pq.read_table(
        _input(contract, "case_repository_mapping"),
        columns=["case_id", "canonical_repository", "ecosystem", "introduction_proxy_date"],
    )
    case_ecosystems = {
        str(row["case_id"]): str(row["ecosystem"])
        for row in case_table.to_pylist()
    }
    if len(case_ecosystems) != contract.expected_case_count:
        raise BenchmarkContractError(
            f"Expected {contract.expected_case_count} unique cases, found {len(case_ecosystems)}"
        )
    metadata_by_case = {
        str(row["case_id"]): row
        for row in metadata_table.to_pylist()
        if str(row["case_id"]) in case_ecosystems
    }
    automatic_input = contract.inputs.get("original_secure_automatic_measurements")
    automatic_by_case: dict[str, bool] = {}
    if automatic_input is not None:
        automatic_table = pq.read_table(
            automatic_input.path,
            columns=["case_id", "historical_lock_path_positive"],
        )
        automatic_by_case = {
            str(row["case_id"]): bool(row["historical_lock_path_positive"])
            for row in automatic_table.to_pylist()
        }
    missing_metadata = sorted(set(case_ecosystems) - set(metadata_by_case))
    if missing_metadata:
        raise BenchmarkContractError(f"Cases missing repository metadata: {missing_metadata}")

    root = repository_root.resolve()
    evidence_root = (
        evidence_directory.resolve()
        if evidence_directory is not None
        else root / "validation/lock-path-forensic-recheck/evidence"
    )
    mapped: list[MappedBenchmarkCase] = []
    for case_id in sorted(case_ecosystems):
        metadata = metadata_by_case[case_id]
        repository = str(metadata["canonical_repository"])
        ecosystem = case_ecosystems[case_id]
        proxy_date = _date_value(metadata["introduction_proxy_date"], "introduction_proxy_date")
        evidence_path = evidence_root / f"{case_id}.json"
        if not evidence_path.is_file():
            automatic = automatic_by_case.get(case_id)
            if automatic is not None:
                classification = (
                    EvidenceClassification.POSITIVE.value
                    if automatic
                    else EvidenceClassification.NEGATIVE.value
                )
                mapped.append(
                    MappedBenchmarkCase(
                        case_id,
                        repository,
                        ecosystem,
                        proxy_date,
                        CaseMappingStatus.FROZEN_API_EVIDENCE,
                        None,
                        None,
                        None,
                        None,
                        "frozen_api_measurement_replay_without_local_git",
                        classification,
                    )
                )
                continue
            mapped.append(
                MappedBenchmarkCase(
                    case_id,
                    repository,
                    ecosystem,
                    proxy_date,
                    CaseMappingStatus.EVIDENCE_RECORD_UNAVAILABLE,
                    None,
                    None,
                    None,
                    None,
                    "no_local_forensic_evidence_record",
                )
            )
            continue
        evidence = _as_mapping(json.loads(evidence_path.read_text(encoding="utf-8")), "evidence")
        direct_git = _as_mapping(evidence.get("direct_git"), "direct_git")
        evidence_hash = sha256_file(evidence_path)
        evidence_identity = (
            str(evidence.get("case_id")),
            str(evidence.get("canonical_repository")),
            str(evidence.get("ecosystem")),
            _date_value(evidence.get("introduction_proxy_date"), "introduction_proxy_date"),
        )
        if evidence_identity != (case_id, repository, ecosystem, proxy_date):
            mapped.append(
                MappedBenchmarkCase(
                    case_id,
                    repository,
                    ecosystem,
                    proxy_date,
                    CaseMappingStatus.METADATA_CONFLICT,
                    evidence_path,
                    evidence_hash,
                    None,
                    None,
                    "forensic_and_frozen_case_metadata_disagree",
                )
            )
            continue
        mirror_value = direct_git.get("mirror_path")
        mirror_path = (root / str(mirror_value)).resolve() if mirror_value else None
        if mirror_path is None or not mirror_path.is_dir():
            status = CaseMappingStatus.MIRROR_UNAVAILABLE
            reason = "forensic_mirror_not_present"
        else:
            try:
                mirror_path.relative_to(root)
            except ValueError:
                status = CaseMappingStatus.METADATA_CONFLICT
                reason = "forensic_mirror_escapes_repository_root"
                mirror_path = None
            else:
                status = CaseMappingStatus.READY
                reason = "local_forensic_mirror_and_pinned_tip_available"
        pinned_tip_value = direct_git.get("default_tip_commit")
        pinned_tip = str(pinned_tip_value) if pinned_tip_value else None
        if status is CaseMappingStatus.READY and pinned_tip is None:
            status = CaseMappingStatus.PINNED_TIP_UNAVAILABLE
            reason = "forensic_default_tip_not_recorded"
        mapped.append(
            MappedBenchmarkCase(
                case_id,
                repository,
                ecosystem,
                proxy_date,
                status,
                evidence_path,
                evidence_hash,
                mirror_path,
                pinned_tip,
                reason,
            )
        )
    return tuple(mapped)


def _indeterminate_row(case: MappedBenchmarkCase, window_months: int) -> BenchmarkReplayRow:
    proxy_at = datetime.combine(case.introduction_proxy_date, datetime.min.time(), tzinfo=UTC)
    pre_boundary = shift_utc_calendar_months(proxy_at, -window_months).date()
    return BenchmarkReplayRow(
        case.case_id,
        case.canonical_repository,
        case.ecosystem,
        case.introduction_proxy_date,
        window_months,
        case.mapping_status.value,
        str(case.evidence_record_path) if case.evidence_record_path else None,
        case.evidence_record_sha256,
        str(case.mirror_path) if case.mirror_path else None,
        case.pinned_tip,
        False,
        False,
        0,
        EvidenceClassification.INDETERMINATE.value,
        case.mapping_reason,
        pre_boundary,
        None,
        None,
        None,
        None,
        None,
        None,
    )


def _frozen_api_row(case: MappedBenchmarkCase, window_months: int) -> BenchmarkReplayRow:
    if case.frozen_api_classification is None:
        raise AssertionError("frozen API mapping lacks a classification")
    proxy_at = datetime.combine(case.introduction_proxy_date, datetime.min.time(), tzinfo=UTC)
    return BenchmarkReplayRow(
        case.case_id,
        case.canonical_repository,
        case.ecosystem,
        case.introduction_proxy_date,
        window_months,
        case.mapping_status.value,
        None,
        None,
        None,
        None,
        False,
        False,
        0,
        case.frozen_api_classification,
        case.mapping_reason,
        shift_utc_calendar_months(proxy_at, -window_months).date(),
        None,
        None,
        None,
        None,
        None,
        None,
    )

def replay_benchmark_case(case: MappedBenchmarkCase, window_months: int) -> BenchmarkReplayRow:
    """Replay one mapped case under the frozen pre-window construct."""
    if case.mapping_status is CaseMappingStatus.FROZEN_API_EVIDENCE:
        return _frozen_api_row(case, window_months)
    if case.mapping_status is not CaseMappingStatus.READY:
        return _indeterminate_row(case, window_months)
    if case.mirror_path is None or case.pinned_tip is None:
        raise AssertionError("READY mapping lacks a mirror or pinned tip")
    spec = FROZEN_BENCHMARK_PATH_SPECS.get(case.ecosystem)
    if spec is None:
        return _indeterminate_row(
            MappedBenchmarkCase(
                **{
                    **asdict(case),
                    "mapping_status": CaseMappingStatus.METADATA_CONFLICT,
                    "mapping_reason": "unsupported_frozen_ecosystem",
                }
            ),
            window_months,
        )
    proxy_at = datetime.combine(case.introduction_proxy_date, datetime.min.time(), tzinfo=UTC)
    history = scan_default_tip_ancestry(case.mirror_path, case.pinned_tip)
    project_history = scan_project_history_dag_compatibility(
        history,
        spec,
        cutoff=shift_utc_calendar_months(proxy_at, -window_months).date(),
    )
    result = assess_dependency_evidence(
        project_history,
        proxy_at=proxy_at,
        window_months=window_months,
        mode=DependencyEvidenceMode.BENCHMARK_PRE_WINDOW,
    )
    occurrence = result.pre_occurrence
    return BenchmarkReplayRow(
        case.case_id,
        case.canonical_repository,
        case.ecosystem,
        case.introduction_proxy_date,
        window_months,
        case.mapping_status.value,
        str(case.evidence_record_path) if case.evidence_record_path else None,
        case.evidence_record_sha256,
        str(case.mirror_path),
        case.pinned_tip,
        history.complete,
        project_history.complete,
        len(history.states),
        result.classification.value,
        result.reason_code,
        result.pre_boundary,
        occurrence.state.sha if occurrence else None,
        occurrence.state.committer_at.date() if occurrence else None,
        occurrence.project_directory if occurrence else None,
        occurrence.manifest_path if occurrence else None,
        occurrence.dependency_path if occurrence else None,
        occurrence.dependency_family if occurrence else None,
    )


def replay_benchmark_cases(
    cases: tuple[MappedBenchmarkCase, ...],
    window_months: int,
) -> tuple[BenchmarkReplayRow, ...]:
    return tuple(
        replay_benchmark_case(case, window_months)
        for case in sorted(cases, key=lambda item: item.case_id)
    )


def summarize_coverage(
    cases: tuple[MappedBenchmarkCase, ...],
    rows: tuple[BenchmarkReplayRow, ...],
    expected_cases: int,
) -> BenchmarkCoverage:
    if len(cases) != expected_cases or len(rows) != expected_cases:
        raise BenchmarkContractError("Coverage summary requires the complete frozen case universe")
    return BenchmarkCoverage(
        expected_cases=expected_cases,
        emitted_cases=len(rows),
        ready_cases=sum(case.mapping_status is CaseMappingStatus.READY for case in cases),
        frozen_api_evidence_cases=sum(
            case.mapping_status is CaseMappingStatus.FROZEN_API_EVIDENCE for case in cases
        ),
        mapped_evidence_cases=sum(case.evidence_record_path is not None for case in cases),
        complete_history_cases=sum(
            row.history_complete and row.project_history_complete for row in rows
        ),
        positive_cases=sum(row.classification == EvidenceClassification.POSITIVE for row in rows),
        negative_cases=sum(row.classification == EvidenceClassification.NEGATIVE for row in rows),
        indeterminate_cases=sum(
            row.classification == EvidenceClassification.INDETERMINATE for row in rows
        ),
    )


def build_case_diffs(
    rows: tuple[BenchmarkReplayRow, ...],
    expected_labels: dict[str, str | None],
) -> tuple[BenchmarkCaseDiff, ...]:
    """Compare only when a caller explicitly supplies already-frozen labels."""
    diffs: list[BenchmarkCaseDiff] = []
    for row in sorted(rows, key=lambda item: item.case_id):
        expected = expected_labels.get(row.case_id)
        if row.classification == EvidenceClassification.INDETERMINATE:
            status = CaseComparisonStatus.MEASUREMENT_INDETERMINATE
        elif expected is None:
            status = CaseComparisonStatus.EXPECTED_UNKNOWN
        elif expected == row.classification:
            status = CaseComparisonStatus.MATCH
        else:
            status = CaseComparisonStatus.MISMATCH
        diffs.append(
            BenchmarkCaseDiff(
                row.case_id,
                expected,
                row.classification,
                status.value,
                row.reason_code,
            )
        )
    return tuple(diffs)


def load_frozen_expected_labels(contract: BenchmarkContract) -> dict[str, str | None]:
    """Load labels only for the explicit post-replay comparison step."""

    table = pq.read_table(
        _input(contract, "combined_lock_results"),
        columns=["case_id", "final_human_classification"],
    )
    mapping = {
        "qualifies": EvidenceClassification.POSITIVE.value,
        "does_not_qualify": EvidenceClassification.NEGATIVE.value,
        "not_assessable": None,
    }
    labels: dict[str, str | None] = {}
    for row in table.to_pylist():
        raw = str(row["final_human_classification"])
        if raw not in mapping:
            raise BenchmarkContractError(f"Unknown frozen human classification: {raw}")
        labels[str(row["case_id"])] = mapping[raw]
    if len(labels) != contract.expected_case_count:
        raise BenchmarkContractError("Frozen label count differs from benchmark case count")
    return labels


def evaluate_blocking_gate(
    contract: BenchmarkContract,
    rows: tuple[BenchmarkReplayRow, ...],
) -> BenchmarkGateResult:
    """Evaluate the pre-frozen 17/0 compatibility gate after replay."""

    table = pq.read_table(
        _input(contract, "combined_lock_results"),
        columns=["case_id", "automatic_lock_positive", "final_human_classification"],
    )
    observed = {row.case_id: row.classification for row in rows}
    original_recovered = repaired_recovered = false_positive = human_negative = 0
    unknown_positive = unknown_negative = unknown_indeterminate = assessable_match = 0
    assessable_count = 0
    for record in table.to_pylist():
        case_id = str(record["case_id"])
        decision = observed[case_id]
        human = str(record["final_human_classification"])
        automatic = bool(record["automatic_lock_positive"])
        if human == "qualifies":
            assessable_count += 1
            assessable_match += decision == EvidenceClassification.POSITIVE.value
            if decision == EvidenceClassification.POSITIVE.value:
                if automatic:
                    original_recovered += 1
                else:
                    repaired_recovered += 1
        elif human == "does_not_qualify":
            assessable_count += 1
            if decision == EvidenceClassification.POSITIVE.value:
                false_positive += 1
            if decision == EvidenceClassification.NEGATIVE.value:
                human_negative += 1
                assessable_match += 1
        elif human == "not_assessable":
            unknown_positive += decision == EvidenceClassification.POSITIVE.value
            unknown_negative += decision == EvidenceClassification.NEGATIVE.value
            unknown_indeterminate += decision == EvidenceClassification.INDETERMINATE.value
        else:
            raise BenchmarkContractError(f"Unknown frozen human classification: {human}")
    passed = original_recovered == 7 and repaired_recovered == 10 and false_positive == 0
    return BenchmarkGateResult(
        original_recovered,
        repaired_recovered,
        false_positive,
        human_negative,
        unknown_positive,
        unknown_negative,
        unknown_indeterminate,
        assessable_match,
        assessable_count,
        passed,
    )


def _write_table_atomically(table: pa.Table, destination: Path) -> None:
    destination.parent.mkdir(parents=True, exist_ok=True)
    temporary_path: Path | None = None
    try:
        with NamedTemporaryFile(dir=destination.parent, suffix=".parquet", delete=False) as handle:
            temporary_path = Path(handle.name)
        pq.write_table(table, temporary_path, compression="zstd")
        os.replace(temporary_path, destination)
        temporary_path = None
    finally:
        if temporary_path is not None:
            temporary_path.unlink(missing_ok=True)


def write_replay_rows(rows: tuple[BenchmarkReplayRow, ...], destination: Path) -> str:
    ordered = sorted(rows, key=lambda row: row.case_id)
    table = pa.Table.from_pylist([asdict(row) for row in ordered], schema=REPLAY_SCHEMA)
    _write_table_atomically(table, destination)
    return sha256_file(destination)


def write_case_diffs(rows: tuple[BenchmarkCaseDiff, ...], destination: Path) -> str:
    ordered = sorted(rows, key=lambda row: row.case_id)
    table = pa.Table.from_pylist([asdict(row) for row in ordered], schema=CASE_DIFF_SCHEMA)
    _write_table_atomically(table, destination)
    return sha256_file(destination)


def config_bundle_sha256(contract: BenchmarkContract) -> str:
    """Stable digest for the verified input manifest, independent of path spelling."""
    digest = hashlib.sha256()
    for input_id, item in sorted(contract.inputs.items()):
        digest.update(f"{input_id}\0{item.sha256}\n".encode())
    return digest.hexdigest()
