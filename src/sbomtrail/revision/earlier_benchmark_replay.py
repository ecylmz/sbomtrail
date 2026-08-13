"""Case-level replay of frozen workflow and temporal human evidence.

This module never broadens the meaning of the old human labels. Workflow replay
tests direct structural parsing only on the workflow files embedded in the
frozen coder-A package. Missing project files needed for indirect resolution
produce an abstention. Temporal rows reconstruct the frozen case-level
assessment; they do not validate the revised first-parent proxy.
"""

from __future__ import annotations

import hashlib
import json
import os
from collections.abc import Mapping, Sequence
from dataclasses import asdict, dataclass
from pathlib import Path
from tempfile import NamedTemporaryFile
from typing import Any

import polars as pl
import pyarrow as pa  # type: ignore[import-untyped]
import pyarrow.parquet as pq  # type: ignore[import-untyped]

from sbomtrail.io import atomic_write_text, sha256_file
from sbomtrail.revision.human_benchmark_replay import (
    BenchmarkContract,
    BenchmarkContractError,
)
from sbomtrail.revision.invocation import Decision
from sbomtrail.revision.workflow import qualify_workflow_text


@dataclass(frozen=True)
class WorkflowReplayRow:
    case_id: str
    ecosystem: str
    original_automatic_classification: str
    frozen_human_classification: str
    revised_direct_classification: str
    comparison_status: str
    workflow_file_count: int
    complete_workflow_file_count: int
    reason_codes_json: str


@dataclass(frozen=True)
class TemporalReferenceRow:
    case_id: str
    ecosystem: str
    original_automatic_classification: str
    frozen_human_assessment: str
    inferred_frozen_reference_classification: str | None
    revised_proxy_classification: str
    comparison_status: str


WORKFLOW_SCHEMA = pa.schema(
    [
        pa.field("case_id", pa.string(), nullable=False),
        pa.field("ecosystem", pa.string(), nullable=False),
        pa.field("original_automatic_classification", pa.string(), nullable=False),
        pa.field("frozen_human_classification", pa.string(), nullable=False),
        pa.field("revised_direct_classification", pa.string(), nullable=False),
        pa.field("comparison_status", pa.string(), nullable=False),
        pa.field("workflow_file_count", pa.int32(), nullable=False),
        pa.field("complete_workflow_file_count", pa.int32(), nullable=False),
        pa.field("reason_codes_json", pa.string(), nullable=False),
    ]
)

TEMPORAL_SCHEMA = pa.schema(
    [
        pa.field("case_id", pa.string(), nullable=False),
        pa.field("ecosystem", pa.string(), nullable=False),
        pa.field("original_automatic_classification", pa.string(), nullable=False),
        pa.field("frozen_human_assessment", pa.string(), nullable=False),
        pa.field("inferred_frozen_reference_classification", pa.string()),
        pa.field("revised_proxy_classification", pa.string(), nullable=False),
        pa.field("comparison_status", pa.string(), nullable=False),
    ]
)


def _input(contract: BenchmarkContract, input_id: str) -> Path:
    try:
        return contract.inputs[input_id].path
    except KeyError as error:
        raise BenchmarkContractError(f"undeclared frozen input: {input_id}") from error


def _json_mapping(path: Path) -> dict[str, Any]:
    loaded = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(loaded, dict):
        raise BenchmarkContractError(f"frozen JSON root must be a mapping: {path}")
    return loaded


def _mapping(value: object, location: str) -> Mapping[str, Any]:
    if not isinstance(value, Mapping) or not all(isinstance(key, str) for key in value):
        raise BenchmarkContractError(f"{location} must be a string-keyed mapping")
    return value


def _sequence(value: object, location: str) -> Sequence[Any]:
    if not isinstance(value, Sequence) or isinstance(value, (str, bytes)):
        raise BenchmarkContractError(f"{location} must be a sequence")
    return value


def _display_to_case(contract: BenchmarkContract) -> dict[tuple[str, str], str]:
    frame = pl.read_parquet(_input(contract, "original_secure_case_mapping"))
    required = {"case_id", "coder", "display_case_id"}
    if not required.issubset(frame.columns):
        raise BenchmarkContractError("secure case mapping lacks required columns")
    result: dict[tuple[str, str], str] = {}
    for row in frame.select(sorted(required)).iter_rows(named=True):
        key = (str(row["coder"]), str(row["display_case_id"]))
        value = str(row["case_id"])
        if key in result and result[key] != value:
            raise BenchmarkContractError(f"conflicting display-case mapping: {key}")
        result[key] = value
    return result


def _flatten_decision(row: Mapping[str, Any]) -> dict[str, str]:
    result: dict[str, str] = {}
    for section in ("workflow_signal", "temporal_observability"):
        raw = row.get(section)
        if isinstance(raw, Mapping):
            for field, value in raw.items():
                result[f"{section}.{field}"] = str(value or "")
    return result


def _coder_decisions(
    contract: BenchmarkContract,
    input_id: str,
    coder: str,
    display_map: Mapping[tuple[str, str], str],
) -> dict[str, dict[str, str]]:
    raw = _json_mapping(_input(contract, input_id))
    decisions = _sequence(raw.get("decisions"), f"{input_id}.decisions")
    result: dict[str, dict[str, str]] = {}
    for index, item in enumerate(decisions):
        row = _mapping(item, f"{input_id}.decisions[{index}]")
        display_id = str(row.get("case_id") or "")
        try:
            case_id = display_map[(coder, display_id)]
        except KeyError as error:
            raise BenchmarkContractError(
                f"unmapped {coder} display case: {display_id}"
            ) from error
        if case_id in result:
            raise BenchmarkContractError(f"duplicate {coder} decision: {case_id}")
        result[case_id] = _flatten_decision(row)
    return result


def _consensus(contract: BenchmarkContract) -> dict[tuple[str, str], str]:
    raw = _json_mapping(_input(contract, "original_human_consensus"))
    if raw.get("status") != "completed_adjudication":
        raise BenchmarkContractError("original adjudication is not complete")
    result: dict[tuple[str, str], str] = {}
    for index, item in enumerate(
        _sequence(raw.get("consensus_decisions"), "consensus_decisions")
    ):
        row = _mapping(item, f"consensus_decisions[{index}]")
        key = (str(row.get("case_id") or ""), str(row.get("field") or ""))
        value = str(row.get("consensus") or "")
        if key[0].startswith("complexity:"):
            continue
        if not all((*key, value)) or key in result:
            raise BenchmarkContractError(f"invalid or duplicate consensus row: {key}")
        result[key] = value
    return result


def _resolved_labels(contract: BenchmarkContract) -> dict[tuple[str, str], str]:
    display_map = _display_to_case(contract)
    left = _coder_decisions(contract, "original_coder_a", "coder-a", display_map)
    right = _coder_decisions(contract, "original_coder_b", "coder-b", display_map)
    if set(left) != set(right):
        raise BenchmarkContractError("coder decision case sets differ")
    consensus = _consensus(contract)
    resolved: dict[tuple[str, str], str] = {}
    for case_id in sorted(left):
        fields = set(left[case_id]) | set(right[case_id])
        for field in fields:
            left_value = left[case_id].get(field, "")
            right_value = right[case_id].get(field, "")
            if left_value == right_value:
                value = left_value
            else:
                try:
                    value = consensus[(case_id, field)]
                except KeyError as error:
                    raise BenchmarkContractError(
                        f"missing disagreement-only consensus: {case_id}/{field}"
                    ) from error
            resolved[(case_id, field)] = value
    unused = set(consensus) - set(resolved)
    if unused:
        raise BenchmarkContractError(f"consensus contains unknown decisions: {sorted(unused)}")
    return resolved


def _case_evidence(
    contract: BenchmarkContract,
) -> dict[str, Mapping[str, Any]]:
    display_map = _display_to_case(contract)
    raw = _json_mapping(_input(contract, "original_coder_a_frozen_evidence"))
    cases = _sequence(raw.get("cases"), "cases")
    result: dict[str, Mapping[str, Any]] = {}
    for index, item in enumerate(cases):
        row = _mapping(item, f"cases[{index}]")
        display_id = str(row.get("case_id") or "")
        try:
            case_id = display_map[("coder-a", display_id)]
        except KeyError as error:
            raise BenchmarkContractError(f"unmapped coder-a evidence: {display_id}") from error
        if case_id in result:
            raise BenchmarkContractError(f"duplicate frozen case evidence: {case_id}")
        result[case_id] = row
    return result


def _automatic_rows(contract: BenchmarkContract) -> dict[str, Mapping[str, Any]]:
    frame = pl.read_parquet(_input(contract, "original_secure_automatic_measurements"))
    result: dict[str, Mapping[str, Any]] = {}
    for row in frame.iter_rows(named=True):
        case_id = str(row["case_id"])
        if case_id in result:
            raise BenchmarkContractError(f"duplicate automatic row: {case_id}")
        result[case_id] = row
    return result


def replay_frozen_earlier_stages(
    contract: BenchmarkContract, registry_path: Path
) -> tuple[tuple[WorkflowReplayRow, ...], tuple[TemporalReferenceRow, ...]]:
    """Replay direct workflow parsing and reconstruct frozen temporal references."""

    labels = _resolved_labels(contract)
    evidence = _case_evidence(contract)
    automatic = _automatic_rows(contract)
    workflow_rows: list[WorkflowReplayRow] = []
    temporal_rows: list[TemporalReferenceRow] = []
    for case_id in sorted(evidence):
        case = evidence[case_id]
        constructs = {str(value) for value in _sequence(case.get("constructs"), "constructs")}
        ecosystem = str(case.get("ecosystem") or "")
        if case_id not in automatic:
            raise BenchmarkContractError(f"missing automatic measurement: {case_id}")
        auto = automatic[case_id]
        if str(auto["ecosystem"]) != ecosystem:
            raise BenchmarkContractError(f"ecosystem mismatch: {case_id}")

        if "workflow_signal" in constructs:
            evidence_block = _mapping(case.get("evidence"), f"{case_id}.evidence")
            files = _sequence(evidence_block.get("workflow_files", []), "workflow_files")
            decisions: list[Decision] = []
            reasons: list[str] = []
            complete_files = 0
            for index, file_value in enumerate(files):
                file_row = _mapping(file_value, f"{case_id}.workflow_files[{index}]")
                content = file_row.get("content")
                if file_row.get("content_available") is not True or not isinstance(content, str):
                    reasons.append("FROZEN_WORKFLOW_CONTENT_UNAVAILABLE")
                    decisions.append(Decision.INDETERMINATE)
                    continue
                complete_files += 1
                result = qualify_workflow_text(content, registry_path)
                decisions.append(result.decision)
                reasons.append(result.reason_code)
            if not files:
                decisions.append(Decision.INDETERMINATE)
                reasons.append("NO_FROZEN_WORKFLOW_FILE")
            if Decision.POSITIVE in decisions:
                revised = Decision.POSITIVE.value
            elif Decision.INDETERMINATE in decisions:
                revised = "ABSTAIN_NOT_HUMAN_VALIDATED"
            else:
                revised = Decision.NEGATIVE.value
            human = labels[(case_id, "workflow_signal.decision")].upper()
            if human == "UNCERTAIN":
                comparison = "EXPECTED_UNKNOWN"
            elif revised == "ABSTAIN_NOT_HUMAN_VALIDATED":
                comparison = "ABSTAIN"
            else:
                comparison = "MATCH" if revised == human else "MISMATCH"
            original = "POSITIVE" if bool(auto["workflow_signal_positive"]) else "NEGATIVE"
            workflow_rows.append(
                WorkflowReplayRow(
                    case_id=case_id,
                    ecosystem=ecosystem,
                    original_automatic_classification=original,
                    frozen_human_classification=human,
                    revised_direct_classification=revised,
                    comparison_status=comparison,
                    workflow_file_count=len(files),
                    complete_workflow_file_count=complete_files,
                    reason_codes_json=json.dumps(sorted(set(reasons)), separators=(",", ":")),
                )
            )

        if "temporal_observability" in constructs:
            original_bool = bool(auto["plausible_pre_post"])
            original = "POSITIVE" if original_bool else "NEGATIVE"
            assessment = labels[(case_id, "temporal_observability.combined_pre_post")]
            if assessment == "correct":
                inferred = original
            elif assessment == "incorrect":
                inferred = "NEGATIVE" if original_bool else "POSITIVE"
            elif assessment == "not_assessable":
                inferred = None
            else:
                raise BenchmarkContractError(
                    f"unexpected temporal assessment: {case_id}/{assessment}"
                )
            temporal_rows.append(
                TemporalReferenceRow(
                    case_id=case_id,
                    ecosystem=ecosystem,
                    original_automatic_classification=original,
                    frozen_human_assessment=assessment.upper(),
                    inferred_frozen_reference_classification=inferred,
                    revised_proxy_classification="NOT_RUN_NONCOMMENSURATE",
                    comparison_status="HISTORICAL_REFERENCE_ONLY",
                )
            )
    return tuple(workflow_rows), tuple(temporal_rows)


def write_earlier_stage_outputs(
    destination: Path,
    workflow_rows: Sequence[WorkflowReplayRow],
    temporal_rows: Sequence[TemporalReferenceRow],
    *,
    contract: BenchmarkContract,
    registry_path: Path,
    code_commit: str,
) -> dict[str, str]:
    """Write deterministic case rows and a timestamp-free validation manifest."""

    destination.mkdir(parents=True, exist_ok=True)
    sorted_workflow = tuple(sorted(workflow_rows, key=lambda row: row.case_id))
    sorted_temporal = tuple(sorted(temporal_rows, key=lambda row: row.case_id))
    tables = {
        "workflow_direct_compatibility.parquet": pa.Table.from_pylist(
            [asdict(row) for row in sorted_workflow], schema=WORKFLOW_SCHEMA
        ),
        "temporal_frozen_reference.parquet": pa.Table.from_pylist(
            [asdict(row) for row in sorted_temporal], schema=TEMPORAL_SCHEMA
        ),
    }
    hashes: dict[str, str] = {}
    for name, table in tables.items():
        path = destination / name
        _write_parquet(table, path)
        hashes[name] = sha256_file(path)
    manifest = {
        "schema_version": 1,
        "status": "COMPLETE_WITH_DECLARED_NONCOMMENSURATE_TEMPORAL_PROXY",
        "code_commit": code_commit,
        "benchmark_config_sha256": sha256_file(contract.config_path),
        "generator_registry_sha256": sha256_file(registry_path),
        "frozen_inputs": {
            key: value.sha256 for key, value in sorted(contract.inputs.items())
        },
        "workflow_summary": _count_workflow(sorted_workflow),
        "temporal_summary": _count_temporal(sorted_temporal),
        "outputs": hashes,
    }
    text = json.dumps(manifest, indent=2, sort_keys=True) + "\n"
    atomic_write_text(destination / "manifest.json", text)
    return {**hashes, "manifest.json": hashlib.sha256(text.encode()).hexdigest()}


def _count_workflow(rows: Sequence[WorkflowReplayRow]) -> Mapping[str, Any]:
    return {
        "case_count": len(rows),
        "comparison_status": {
            value: sum(row.comparison_status == value for row in rows)
            for value in sorted({row.comparison_status for row in rows})
        },
        "revised_direct_classification": {
            value: sum(row.revised_direct_classification == value for row in rows)
            for value in sorted({row.revised_direct_classification for row in rows})
        },
    }


def _count_temporal(rows: Sequence[TemporalReferenceRow]) -> Mapping[str, Any]:
    return {
        "case_count": len(rows),
        "frozen_human_assessment": {
            value: sum(row.frozen_human_assessment == value for row in rows)
            for value in sorted({row.frozen_human_assessment for row in rows})
        },
        "revised_proxy_human_validation_claim_permitted": False,
    }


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
        )
        os.replace(temporary, destination)
        destination.chmod(0o644)
        temporary = None
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)
