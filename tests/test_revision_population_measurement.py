from __future__ import annotations

import hashlib
import json
import os
import subprocess
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pyarrow as pa  # type: ignore[import-untyped]
import pyarrow.parquet as pq  # type: ignore[import-untyped]
import pytest

import sbomtrail.revision.population_measurement as population_measurement
from sbomtrail.io import sha256_file
from sbomtrail.revision.local_git import GitBlobBatchReader
from sbomtrail.revision.population_measurement import measure_population
from sbomtrail.revision.repository_acquisition import (
    ACQUISITION_PROVENANCE_SCHEMA_VERSION,
    ACQUISITION_SOURCE_BUNDLE_PATHS,
    LEGACY_ACQUISITION_PROVENANCE_SCHEMA_VERSION,
    PRIVATE_RESEARCH_WORKSPACE_ROLE,
    CodeProvenance,
    SourceFileHash,
)

METHODOLOGY = Path("configs/revision_v1/methodology.yaml")
REGISTRY = Path("configs/revision_v1/generator_registry.yaml")
MEASUREMENT_COMMIT = "a" * 40
ACQUISITION_COMMIT = "b" * 40


def _code_provenance() -> CodeProvenance:
    files = tuple(
        SourceFileHash(path, hashlib.sha256(path.encode()).hexdigest())
        for path in sorted(ACQUISITION_SOURCE_BUNDLE_PATHS)
    )
    bundle_payload = {item.path: item.sha256 for item in files}
    bundle = hashlib.sha256(
        (json.dumps(bundle_payload, sort_keys=True, separators=(",", ":")) + "\n").encode()
    ).hexdigest()
    return CodeProvenance(
        schema_version=ACQUISITION_PROVENANCE_SCHEMA_VERSION,
        executing_repository_role=PRIVATE_RESEARCH_WORKSPACE_ROLE,
        executing_commit=ACQUISITION_COMMIT,
        executed_source_files=files,
        executed_source_bundle_sha256=bundle,
        private_origin_commit=ACQUISITION_COMMIT,
        public_mirror_commit=None,
    )


def _legacy_code_provenance() -> CodeProvenance:
    current = _code_provenance()
    return CodeProvenance(
        schema_version=LEGACY_ACQUISITION_PROVENANCE_SCHEMA_VERSION,
        executing_repository_role=PRIVATE_RESEARCH_WORKSPACE_ROLE,
        executing_commit=current.executing_commit,
        executed_source_files=current.executed_source_files,
        executed_source_bundle_sha256=current.executed_source_bundle_sha256,
        private_origin_commit=current.executing_commit,
        public_mirror_commit=None,
    )


def _git(repository: Path, *arguments: str, environment: dict[str, str] | None = None) -> str:
    completed = subprocess.run(
        ["git", "-C", str(repository), *arguments],
        check=True,
        capture_output=True,
        text=True,
        env=environment,
    )
    return completed.stdout.strip()


def _commit(
    repository: Path,
    message: str,
    timestamp: datetime,
    *,
    allow_empty: bool = False,
) -> str:
    environment = os.environ.copy()
    iso = timestamp.astimezone(UTC).isoformat()
    environment.update({"GIT_AUTHOR_DATE": iso, "GIT_COMMITTER_DATE": iso})
    arguments = ["commit", "-m", message]
    if allow_empty:
        arguments.append("--allow-empty")
    _git(repository, *arguments, environment=environment)
    return _git(repository, "rev-parse", "HEAD")


def _repository(tmp_path: Path, name: str, *, unresolved: bool) -> tuple[Path, str, str]:
    checkout = tmp_path / f"{name}-checkout"
    checkout.mkdir()
    _git(checkout, "init", "-b", "main")
    _git(checkout, "config", "user.name", "Fixture")
    _git(checkout, "config", "user.email", "fixture@example.invalid")
    nested = checkout / "packages/app"
    nested.mkdir(parents=True)
    (nested / "package.json").write_text('{"name":"fixture"}\n', encoding="utf-8")
    (nested / "package-lock.json").write_text(
        '{"name":"fixture","lockfileVersion":3}\n', encoding="utf-8"
    )
    (checkout / "pom.xml").write_text("<project/>\n", encoding="utf-8")
    workflow = checkout / ".github/workflows/sbom-npm.yml"
    workflow.parent.mkdir(parents=True)
    if unresolved:
        workflow.write_text(
            "jobs:\n  build:\n    steps:\n      - run: bash scripts/sbom.sh\n",
            encoding="utf-8",
        )
    _git(checkout, "add", ".")
    initial = _commit(checkout, "initial", datetime(2019, 1, 1, tzinfo=UTC))
    if unresolved:
        tip = initial
    else:
        for index in range(101):
            _commit(
                checkout,
                f"filler-{index:03d}",
                datetime(2019, 1, 2, tzinfo=UTC) + timedelta(days=index),
                allow_empty=True,
            )
        workflow.write_text(
            "jobs:\n  sbom:\n    steps:\n"
            "      - working-directory: packages/app\n"
            "        run: cyclonedx-npm --output-file bom.json && mvn makeBom\n",
            encoding="utf-8",
        )
        maven_workflow = checkout / ".github/workflows/sbom-maven.yml"
        maven_workflow.write_text(
            "jobs:\n  sbom:\n    steps:\n      - working-directory: .\n        run: mvn makeBom\n",
            encoding="utf-8",
        )
        python_workflow = checkout / ".github/workflows/sbom-python.yml"
        python_workflow.write_text(
            "jobs:\n  sbom:\n    steps:\n"
            "      - working-directory: packages/python\n"
            "        run: cyclonedx-py environment\n",
            encoding="utf-8",
        )
        _git(checkout, "add", ".github/workflows")
        earliest = _commit(checkout, "add sbom", datetime(2020, 2, 1, tzinfo=UTC))
        python_project = checkout / "packages/python"
        python_project.mkdir()
        (python_project / "setup.py").write_text("from setuptools import setup\n")
        _git(checkout, "add", "packages/python/setup.py")
        _commit(checkout, "add python project boundary", datetime(2020, 3, 1, tzinfo=UTC))
        (nested / "package-lock.json").write_text(
            '{"name":"fixture","lockfileVersion":3,"packages":{}}\n',
            encoding="utf-8",
        )
        _git(checkout, "add", "packages/app/package-lock.json")
        _commit(checkout, "post boundary", datetime(2021, 3, 1, tzinfo=UTC))
        workflow.unlink()
        maven_workflow.unlink()
        python_workflow.unlink()
        _git(checkout, "add", "-u")
        tip = _commit(checkout, "delete workflow", datetime(2021, 4, 1, tzinfo=UTC))
        assert earliest != tip
    bare = tmp_path / f"{name}.git"
    subprocess.run(
        ["git", "clone", "--bare", str(checkout), str(bare)],
        check=True,
        capture_output=True,
        text=True,
    )
    return bare, tip, initial


def _unrelated_repository(tmp_path: Path) -> tuple[Path, str]:
    checkout = tmp_path / "unrelated-checkout"
    (checkout / "examples/demo").mkdir(parents=True)
    _git(checkout, "init", "-b", "main")
    _git(checkout, "config", "user.name", "Fixture")
    _git(checkout, "config", "user.email", "fixture@example.invalid")
    (checkout / "examples/demo/package.json").write_text(
        '{"name":"unrelated-example"}\n', encoding="utf-8"
    )
    workflow = checkout / ".github/workflows/sbom.yml"
    workflow.parent.mkdir(parents=True)
    workflow.write_text(
        "jobs:\n  sbom:\n    steps:\n      - uses: anchore/sbom-action@v0\n",
        encoding="utf-8",
    )
    _git(checkout, "add", ".")
    tip = _commit(checkout, "unrelated fixture", datetime(2020, 1, 1, tzinfo=UTC))
    bare = tmp_path / "unrelated.git"
    subprocess.run(
        ["git", "clone", "--bare", str(checkout), str(bare)],
        check=True,
        capture_output=True,
        text=True,
    )
    return bare, tip


def _write_snapshot(path: Path, rows: list[dict[str, str]]) -> None:
    table = pa.Table.from_pylist(
        rows,
        schema=pa.schema(
            [
                pa.field("state", pa.string(), nullable=False),
                pa.field("github_node_id", pa.string(), nullable=False),
                pa.field("canonical_repository", pa.string(), nullable=False),
                pa.field("default_branch", pa.string(), nullable=False),
                pa.field("pinned_default_tip_sha", pa.string(), nullable=False),
            ]
        ),
    )
    path.parent.mkdir(parents=True, exist_ok=True)
    pq.write_table(table, path)


def _write_json(path: Path, value: object) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, sort_keys=True, separators=(",", ":")) + "\n")


def _manifest(
    cache_root: Path,
    *,
    node_id: str,
    canonical: str,
    tip: str,
    repository: Path,
    source_sha: str,
    state: str = "COMPLETE",
    failure_reason: str | None = None,
) -> tuple[Path, str]:
    relative_repository = repository.relative_to(cache_root).as_posix()
    payload: dict[str, Any] = {
        "schema_version": ACQUISITION_PROVENANCE_SCHEMA_VERSION,
        "run_id": "fixture-acquisition",
        "methodology_sha256": sha256_file(METHODOLOGY),
        "access_profile": "public_unauthenticated_only",
        "source_snapshot_sha256": source_sha,
        "code_provenance": _code_provenance().payload(),
        "github_node_id": node_id,
        "canonical_repository": canonical,
        "default_branch": "main",
        "pinned_default_tip_sha": tip,
        "pinned_ref": f"refs/sbomtrail/pinned/{tip}",
        "cache_key": hashlib.sha256(node_id.encode()).hexdigest(),
        "repository_path": relative_repository,
        "clone_contract": {
            "access_profile": "public_unauthenticated_only",
            "bare": True,
            "shallow": False,
            "single_branch": True,
            "partial_filter": "blob:none",
            "fetch_exact_pinned_tip": True,
            "tags": False,
            "submodules": False,
        },
        "state": state,
        "failure_reason": failure_reason,
        "resolved_tip": tip if state == "COMPLETE" else None,
        "checks": {
            "pinned_tip_resolves": True,
            "is_shallow_repository_is_false": True,
            "complete_default_tip_ancestry_rev_list": True,
            "every_scientifically_examined_tree_and_blob_resolves": True,
            "git_fsck_connectivity_only_passes": True,
        },
    }
    path = cache_root / "runs/fixture-acquisition/manifests" / f"{payload['cache_key']}-{tip}.json"
    _write_json(path, payload)
    return path, sha256_file(path)


def _fixture_inputs(tmp_path: Path) -> tuple[Path, Path, Path, str]:
    cache_root = tmp_path / "cache"
    cache_root.mkdir()
    direct_repository, direct_tip, _initial = _repository(cache_root, "direct", unresolved=False)
    unresolved_repository, unresolved_tip, _ = _repository(
        cache_root, "unresolved", unresolved=True
    )
    unrelated_repository, unrelated_tip = _unrelated_repository(cache_root)
    missing_tip = "c" * 40
    snapshot = tmp_path / "repository_snapshot.parquet"
    rows = [
        {
            "state": "ELIGIBLE",
            "github_node_id": "NODE_DIRECT",
            "canonical_repository": "example/direct",
            "default_branch": "main",
            "pinned_default_tip_sha": direct_tip,
        },
        {
            "state": "ELIGIBLE",
            "github_node_id": "NODE_INCOMPLETE",
            "canonical_repository": "example/incomplete",
            "default_branch": "main",
            "pinned_default_tip_sha": direct_tip,
        },
        {
            "state": "ELIGIBLE",
            "github_node_id": "NODE_MISSING",
            "canonical_repository": "example/missing",
            "default_branch": "main",
            "pinned_default_tip_sha": missing_tip,
        },
        {
            "state": "ELIGIBLE",
            "github_node_id": "NODE_UNRELATED",
            "canonical_repository": "example/unrelated",
            "default_branch": "main",
            "pinned_default_tip_sha": unrelated_tip,
        },
        {
            "state": "ELIGIBLE",
            "github_node_id": "NODE_UNRESOLVED",
            "canonical_repository": "example/unresolved",
            "default_branch": "main",
            "pinned_default_tip_sha": unresolved_tip,
        },
    ]
    _write_snapshot(snapshot, rows)
    source_sha = sha256_file(snapshot)
    references: list[dict[str, str]] = []
    for node_id, canonical, tip, repository in (
        ("NODE_DIRECT", "example/direct", direct_tip, direct_repository),
        ("NODE_INCOMPLETE", "example/incomplete", direct_tip, direct_repository),
        ("NODE_UNRELATED", "example/unrelated", unrelated_tip, unrelated_repository),
        ("NODE_UNRESOLVED", "example/unresolved", unresolved_tip, unresolved_repository),
    ):
        path, digest = _manifest(
            cache_root,
            node_id=node_id,
            canonical=canonical,
            tip=tip,
            repository=repository,
            source_sha=source_sha,
            state="INDETERMINATE" if node_id == "NODE_INCOMPLETE" else "COMPLETE",
            failure_reason="FETCH_FAILED" if node_id == "NODE_INCOMPLETE" else None,
        )
        references.append(
            {
                "cache_key": hashlib.sha256(node_id.encode()).hexdigest(),
                "pinned_ref": f"refs/sbomtrail/pinned/{tip}",
                "manifest_path": path.relative_to(cache_root).as_posix(),
                "manifest_sha256": digest,
            }
        )
    summary = cache_root / "runs/fixture-acquisition/summary.json"
    _write_json(
        summary,
        {
            "schema_version": ACQUISITION_PROVENANCE_SCHEMA_VERSION,
            "run_id": "fixture-acquisition",
            "methodology_sha256": sha256_file(METHODOLOGY),
            "access_profile": "public_unauthenticated_only",
            "source_snapshot_sha256": source_sha,
            "code_provenance": _code_provenance().payload(),
            "repository_count": 4,
            "state_counts": {"COMPLETE": 3, "INDETERMINATE": 1},
            "failure_counts": {"FETCH_FAILED": 1},
            "manifests": references,
        },
    )
    return snapshot, summary, cache_root, direct_tip


def _rewrite_acquisition_as_legacy(summary_path: Path, cache_root: Path) -> None:
    summary = json.loads(summary_path.read_text(encoding="utf-8"))
    provenance = _legacy_code_provenance().payload()
    for reference in summary["manifests"]:
        manifest_path = cache_root / reference["manifest_path"]
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        manifest["schema_version"] = LEGACY_ACQUISITION_PROVENANCE_SCHEMA_VERSION
        manifest["code_provenance"] = provenance
        _write_json(manifest_path, manifest)
        reference["manifest_sha256"] = sha256_file(manifest_path)
    summary["schema_version"] = LEGACY_ACQUISITION_PROVENANCE_SCHEMA_VERSION
    summary["code_provenance"] = provenance
    _write_json(summary_path, summary)


def _run(tmp_path: Path, output_name: str) -> tuple[dict[str, Any], list[dict[str, Any]], Any]:
    snapshot, summary, cache_root, direct_tip = _fixture_inputs(tmp_path)
    output = tmp_path / output_name
    result = measure_population(
        repository_snapshot=snapshot,
        acquisition_summary=summary,
        cache_root=cache_root,
        methodology_path=METHODOLOGY,
        registry_path=REGISTRY,
        output_directory=output,
        run_id="fixture-measurement",
        code_commit=MEASUREMENT_COMMIT,
        acquisition_code_commit=ACQUISITION_COMMIT,
    )
    workflow_rows = {
        row["github_node_id"]: row for row in pq.read_table(result.workflow_ledger).to_pylist()
    }
    pair_rows = pq.read_table(result.pair_ledger).to_pylist()
    return workflow_rows, pair_rows, (result, direct_tip)


def test_population_measurement_covers_history_and_fails_closed(tmp_path: Path) -> None:
    workflow, pairs, (_outputs, direct_tip) = _run(tmp_path, "output")
    direct = workflow["NODE_DIRECT"]
    assert direct["history_state_count"] > 100
    assert direct["direct_classification"] == "POSITIVE"
    assert direct["earliest_direct_commit"] != direct_tip
    assert direct["earliest_direct_path"] == ".github/workflows/sbom-maven.yml"
    assert ".github/workflows/sbom-npm.yml" in json.loads(direct["workflow_paths_examined_json"])

    unresolved = workflow["NODE_UNRESOLVED"]
    assert unresolved["direct_classification"] == "INDETERMINATE"
    assert "PROJECT_CALL" in unresolved["unresolved_evidence_json"]
    missing = workflow["NODE_MISSING"]
    assert missing["direct_classification"] == "INDETERMINATE"
    assert missing["direct_reason_code"] == "ACQUISITION_MANIFEST_MISSING"
    missing_pairs = [row for row in pairs if row["github_node_id"] == "NODE_MISSING"]
    assert len(missing_pairs) == 6
    assert {row["ecosystem_classification"] for row in missing_pairs} == {"INDETERMINATE"}
    assert {row["temporal_classification"] for row in missing_pairs} == {"INDETERMINATE"}
    incomplete_pairs = [row for row in pairs if row["github_node_id"] == "NODE_INCOMPLETE"]
    assert len(incomplete_pairs) == 6
    assert {row["ecosystem_classification"] for row in incomplete_pairs} == {"INDETERMINATE"}
    assert {row["workflow_reason_code"] for row in incomplete_pairs} == {"FETCH_FAILED"}

    direct_pairs = [row for row in pairs if row["github_node_id"] == "NODE_DIRECT"]
    npm_12 = next(
        row for row in direct_pairs if row["ecosystem"] == "npm" and row["window_months"] == 12
    )
    assert json.loads(npm_12["manifest_paths_json"]) == ["packages/app/package.json"]
    assert npm_12["introduction_proxy_classification"] == "POSITIVE"
    assert npm_12["introduction_proxy_path"] == ".github/workflows/sbom-npm.yml"
    bound = json.loads(npm_12["introduction_proxy_evidence_json"])
    assert {item["manifest_path"] for item in bound} == {"packages/app/package.json"}
    assert {item["project_directory"] for item in bound} == {"packages/app"}
    assert {item["evidence"]["generator_id"] for item in bound} == {"cyclonedx_npm"}
    assert npm_12["temporal_classification"] == "POSITIVE"
    assert npm_12["dependency_classification"] == "POSITIVE"
    assert npm_12["dependency_pre_path"] == "packages/app/package-lock.json"
    maven_12 = next(
        row for row in direct_pairs if row["ecosystem"] == "Maven" and row["window_months"] == 12
    )
    assert maven_12["dependency_classification"] == "NOT_APPLICABLE"

    pypi_12 = next(
        row for row in direct_pairs if row["ecosystem"] == "PyPI" and row["window_months"] == 12
    )
    assert pypi_12["introduction_proxy_commit"] != direct["earliest_direct_commit"]
    assert pypi_12["introduction_proxy_committer_at"] == datetime(2020, 3, 1, tzinfo=UTC)

    unrelated_npm = next(
        row
        for row in pairs
        if row["github_node_id"] == "NODE_UNRELATED"
        and row["ecosystem"] == "npm"
        and row["window_months"] == 12
    )
    assert workflow["NODE_UNRELATED"]["direct_classification"] == "POSITIVE"
    assert unrelated_npm["workflow_classification"] == "INDETERMINATE"
    assert unrelated_npm["workflow_reason_code"] == ("PROJECT_BOUNDARY_RELEVANCE_NOT_ESTABLISHED")

    workflow_fields = (
        "github_node_id",
        "history_state_count",
        "workflow_material_state_count",
        "workflow_revision_count",
        "workflow_paths_examined_json",
        "direct_classification",
        "direct_reason_code",
        "earliest_direct_committer_at",
        "earliest_direct_author_at",
        "earliest_direct_path",
        "direct_evidence_json",
        "unresolved_evidence_json",
    )
    pair_fields = (
        "github_node_id",
        "ecosystem",
        "window_months",
        "ecosystem_classification",
        "ecosystem_reason_code",
        "manifest_paths_json",
        "project_history_complete",
        "project_history_errors_json",
        "project_material_state_count",
        "workflow_classification",
        "workflow_reason_code",
        "introduction_proxy_classification",
        "introduction_proxy_reason_code",
        "introduction_proxy_committer_at",
        "introduction_proxy_path",
        "introduction_proxy_evidence_json",
        "temporal_classification",
        "temporal_reason_code",
        "pre_boundary",
        "post_boundary",
        "dependency_classification",
        "dependency_reason_code",
        "dependency_pre_path",
        "dependency_post_path",
    )
    golden_projection = {
        "workflow": [
            {field: row[field] for field in workflow_fields}
            for _node, row in sorted(workflow.items())
        ],
        "pairs": [
            {field: row[field] for field in pair_fields}
            for row in sorted(
                pairs,
                key=lambda item: (
                    item["github_node_id"],
                    item["ecosystem"],
                    item["window_months"],
                ),
            )
        ],
    }
    golden_digest = hashlib.sha256(
        json.dumps(
            golden_projection,
            sort_keys=True,
            separators=(",", ":"),
            default=str,
        ).encode()
    ).hexdigest()
    assert golden_digest == "4a7b66e545dd4a1e2e5938ba64358efc95d7c4ef5a13184a2d79a966ebe141ed"


def test_population_outputs_are_byte_deterministic(tmp_path: Path) -> None:
    snapshot, summary, cache_root, _tip = _fixture_inputs(tmp_path)
    results = []
    for name in ("output-a", "output-b"):
        results.append(
            measure_population(
                repository_snapshot=snapshot,
                acquisition_summary=summary,
                cache_root=cache_root,
                methodology_path=METHODOLOGY,
                registry_path=REGISTRY,
                output_directory=tmp_path / name,
                run_id="fixture-measurement",
                code_commit=MEASUREMENT_COMMIT,
                acquisition_code_commit=ACQUISITION_COMMIT,
            )
        )
    assert results[0].output_sha256 == results[1].output_sha256


def test_population_accepts_truthful_legacy_private_acquisition(tmp_path: Path) -> None:
    snapshot, summary, cache_root, _tip = _fixture_inputs(tmp_path)
    _rewrite_acquisition_as_legacy(summary, cache_root)
    result = measure_population(
        repository_snapshot=snapshot,
        acquisition_summary=summary,
        cache_root=cache_root,
        methodology_path=METHODOLOGY,
        registry_path=REGISTRY,
        output_directory=tmp_path / "legacy-output",
        run_id="fixture-legacy-measurement",
        code_commit=MEASUREMENT_COMMIT,
        acquisition_code_commit=ACQUISITION_COMMIT,
    )
    assert pq.read_table(result.workflow_ledger).num_rows == 5


def test_population_rejects_wrong_acquisition_code_revision(tmp_path: Path) -> None:
    snapshot, summary, cache_root, _tip = _fixture_inputs(tmp_path)
    try:
        measure_population(
            repository_snapshot=snapshot,
            acquisition_summary=summary,
            cache_root=cache_root,
            methodology_path=METHODOLOGY,
            registry_path=REGISTRY,
            output_directory=tmp_path / "output",
            run_id="fixture-measurement",
            code_commit=MEASUREMENT_COMMIT,
            acquisition_code_commit="d" * 40,
        )
    except ValueError as error:
        assert "required code revision" in str(error)
    else:
        raise AssertionError("mismatched acquisition code revision was accepted")


def test_population_reader_lease_closes_on_exception(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    closed: list[Path] = []

    def record_close(reader: GitBlobBatchReader) -> None:
        closed.append(reader.repository)

    def fail_after_open(**kwargs: Any) -> Any:
        kwargs["reader_lease"].open(tmp_path)
        raise RuntimeError("forced measurement failure")

    monkeypatch.setattr(GitBlobBatchReader, "close", record_close)
    monkeypatch.setattr(population_measurement, "_measure_population", fail_after_open)
    with pytest.raises(RuntimeError, match="forced measurement failure"):
        measure_population(
            repository_snapshot=tmp_path / "unused-snapshot.parquet",
            acquisition_summary=tmp_path / "unused-summary.json",
            cache_root=tmp_path,
            methodology_path=METHODOLOGY,
            registry_path=REGISTRY,
            output_directory=tmp_path / "unused-output",
            run_id="unused-run",
            code_commit=MEASUREMENT_COMMIT,
            acquisition_code_commit=ACQUISITION_COMMIT,
        )
    assert closed == [tmp_path.resolve()]
