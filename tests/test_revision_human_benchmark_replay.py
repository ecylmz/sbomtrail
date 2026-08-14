from __future__ import annotations

import hashlib
import json
import os
import subprocess
from pathlib import Path

import pyarrow as pa
import pyarrow.parquet as pq
import pytest
import yaml

from sbomtrail.revision.human_benchmark_replay import (
    CASE_DIFF_SCHEMA,
    REPLAY_SCHEMA,
    BenchmarkCaseDiff,
    BenchmarkContractError,
    CaseComparisonStatus,
    CaseMappingStatus,
    build_case_diffs,
    load_and_verify_benchmark_contract,
    load_benchmark_case_index,
    replay_benchmark_cases,
    summarize_coverage,
    write_case_diffs,
    write_replay_rows,
)
from sbomtrail.revision.temporal import EvidenceClassification


def _git(repository: Path, *arguments: str, environment: dict[str, str] | None = None) -> str:
    completed = subprocess.run(
        ["git", "-C", str(repository), *arguments],
        check=True,
        capture_output=True,
        text=True,
        env=environment,
    )
    return completed.stdout.strip()


def _make_mirror(root: Path) -> tuple[Path, str]:
    source = root / "source"
    source.mkdir()
    _git(source, "init", "-b", "main")
    _git(source, "config", "user.name", "Replay Test")
    _git(source, "config", "user.email", "replay@example.invalid")
    (source / "package.json").write_text("{}\n", encoding="utf-8")
    (source / "package-lock.json").write_text("{}\n", encoding="utf-8")
    environment = os.environ.copy()
    environment.update(
        {
            "GIT_AUTHOR_DATE": "2024-01-01T00:00:00Z",
            "GIT_COMMITTER_DATE": "2024-01-01T00:00:00Z",
        }
    )
    _git(source, "add", "-A", environment=environment)
    _git(source, "commit", "-m", "frozen state", environment=environment)
    tip = _git(source, "rev-parse", "HEAD")
    mirror = root / "mirrors" / "example__project.git"
    mirror.parent.mkdir()
    subprocess.run(
        ["git", "clone", "--mirror", str(source), str(mirror)],
        check=True,
        capture_output=True,
        text=True,
    )
    return mirror, tip


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _build_fixture(root: Path) -> tuple[Path, Path]:
    mirror, tip = _make_mirror(root)
    combined = root / "combined.parquet"
    pq.write_table(
        pa.Table.from_pylist(
            [
                {"case_id": "case-a", "ecosystem": "npm"},
                {"case_id": "case-b", "ecosystem": "PyPI"},
            ]
        ),
        combined,
    )
    mapping = root / "mapping.parquet"
    pq.write_table(
        pa.Table.from_pylist(
            [
                {
                    "case_id": "case-a",
                    "canonical_repository": "example/project",
                    "ecosystem": "npm",
                    "introduction_proxy_date": "2024-03-31",
                },
                {
                    "case_id": "case-b",
                    "canonical_repository": "example/missing",
                    "ecosystem": "PyPI",
                    "introduction_proxy_date": "2024-03-31",
                },
            ]
        ),
        mapping,
    )
    evidence_directory = root / "evidence"
    evidence_directory.mkdir()
    evidence = evidence_directory / "case-a.json"
    evidence.write_text(
        json.dumps(
            {
                "case_id": "case-a",
                "canonical_repository": "example/project",
                "ecosystem": "npm",
                "introduction_proxy_date": "2024-03-31",
                "direct_git": {
                    "mirror_path": str(mirror.relative_to(root)),
                    "default_tip_commit": tip,
                },
                "outcome_data_used": False,
            }
        ),
        encoding="utf-8",
    )
    config = root / "human_benchmarks.yaml"
    config.write_text(
        yaml.safe_dump(
            {
                "schema_version": 1,
                "new_human_coding_permitted": False,
                "label_tuning_permitted": False,
                "inputs": [
                    {
                        "id": "combined_lock_results",
                        "path": combined.name,
                        "sha256": _sha256(combined),
                    },
                    {
                        "id": "case_repository_mapping",
                        "path": mapping.name,
                        "sha256": _sha256(mapping),
                    },
                ],
                "benchmark_compatible_lock_replay": {
                    "construct": "historical_pre_dependency_evidence",
                    "window_months": 1,
                },
                "lock_strata": [{"id": "synthetic", "expected_cases": 2}],
            },
            sort_keys=True,
        ),
        encoding="utf-8",
    )
    return config, evidence_directory


def test_label_blind_replay_reports_coverage_and_indeterminate(tmp_path: Path) -> None:
    config, evidence_directory = _build_fixture(tmp_path)
    contract = load_and_verify_benchmark_contract(tmp_path, config)
    cases = load_benchmark_case_index(
        tmp_path,
        contract,
        evidence_directory=evidence_directory,
    )
    rows = replay_benchmark_cases(cases, contract.window_months)
    coverage = summarize_coverage(cases, rows, contract.expected_case_count)

    assert [case.mapping_status for case in cases] == [
        CaseMappingStatus.READY,
        CaseMappingStatus.EVIDENCE_RECORD_UNAVAILABLE,
    ]
    assert rows[0].classification == EvidenceClassification.POSITIVE
    assert rows[0].pre_dependency_path == "package-lock.json"
    assert rows[1].classification == EvidenceClassification.INDETERMINATE
    assert coverage.ready_cases == 1
    assert coverage.positive_cases == 1
    assert coverage.indeterminate_cases == 1


def test_contract_hash_mismatch_fails_closed(tmp_path: Path) -> None:
    config, _ = _build_fixture(tmp_path)
    mapping = tmp_path / "mapping.parquet"
    mapping.write_bytes(mapping.read_bytes() + b"drift")
    with pytest.raises(BenchmarkContractError, match="hash mismatch"):
        load_and_verify_benchmark_contract(tmp_path, config)


def test_replay_and_case_diff_outputs_have_explicit_stable_schemas(tmp_path: Path) -> None:
    config, evidence_directory = _build_fixture(tmp_path)
    contract = load_and_verify_benchmark_contract(tmp_path, config)
    cases = load_benchmark_case_index(
        tmp_path,
        contract,
        evidence_directory=evidence_directory,
    )
    rows = replay_benchmark_cases(cases, contract.window_months)
    diffs = build_case_diffs(
        rows,
        {"case-a": EvidenceClassification.POSITIVE.value, "case-b": None},
    )
    replay_path = tmp_path / "replay.parquet"
    diff_path = tmp_path / "diff.parquet"
    write_replay_rows(rows, replay_path)
    write_case_diffs(diffs, diff_path)

    assert pq.read_schema(replay_path).equals(REPLAY_SCHEMA)
    assert pq.read_schema(diff_path).equals(CASE_DIFF_SCHEMA)
    assert [diff.comparison_status for diff in diffs] == [
        CaseComparisonStatus.MATCH,
        CaseComparisonStatus.MEASUREMENT_INDETERMINATE,
    ]


def test_case_diff_schema_preserves_unknown_expectation() -> None:
    row = BenchmarkCaseDiff(
        case_id="case",
        expected_human_classification=None,
        observed_classification=EvidenceClassification.NEGATIVE.value,
        comparison_status=CaseComparisonStatus.EXPECTED_UNKNOWN.value,
        observed_reason_code="synthetic",
    )
    table = pa.Table.from_pylist([row.__dict__], schema=CASE_DIFF_SCHEMA)
    assert table.column("expected_human_classification").null_count == 1
    assert table.column("comparison_status").to_pylist() == ["EXPECTED_UNKNOWN"]
