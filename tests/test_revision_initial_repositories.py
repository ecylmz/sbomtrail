from __future__ import annotations

import hashlib
import json
import shutil
import subprocess
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pyarrow as pa
import pyarrow.parquet as pq
import pytest

from sbomtrail.revision.discovery import RecallMembership
from sbomtrail.revision.discovery_run_diagnostics import DiscoveryDiagnosticError
from sbomtrail.revision.initial_repositories import (
    MATERIALIZER_SOURCE_PATHS,
    MINIMUM_FREE_BYTES,
    BatchProvenance,
    InitialRepositoryError,
    InitialRepositoryRequest,
    _source_bundle,
    acquire_frozen_ready_repositories,
    build_initial_repository_plan,
    build_publication_bytes,
    materialize_initial_repositories,
    validate_and_plan,
    validate_full_pinned_repository,
    validate_minimum_free_bytes,
)
from sbomtrail.revision.reverse_composite import (
    CallerAcquisitionBatch,
    PinnedRepository,
    git_snapshot_sha256,
)


def _write_ready(path: Path, rows: list[dict[str, object]]) -> Path:
    schema = pa.schema(
        [
            ("state", pa.string()),
            ("github_node_id", pa.string()),
            ("requested_identity", pa.string()),
            ("canonical_repository", pa.string()),
            ("default_branch", pa.string()),
            ("pinned_default_tip_sha", pa.string()),
            ("source_response_record_id", pa.string()),
        ]
    )
    pq.write_table(pa.Table.from_pylist(rows, schema=schema), path)
    return path


def _static(*memberships: RecallMembership) -> Any:
    return SimpleNamespace(
        run_manifest_sha256="a" * 64,
        identity=SimpleNamespace(
            config_sha256="b" * 64,
            source_tree_sha256="c" * 64,
        ),
        queries=(SimpleNamespace(memberships=memberships),),
    )


def _membership(node: str, name: str, query: str = "q1") -> RecallMembership:
    return RecallMembership(
        query,
        "workflow_direct_action",
        f"{query}:size-0-9",
        node,
        ".github/workflows/sbom.yml",
        "d" * 40,
        name,
    )


def _bundle(_root: Path) -> dict[str, object]:
    return {
        "code_commit": "f" * 40,
        "files": [{"path": "uv.lock", "sha256": "0" * 64}],
        "source_bundle_sha256": "1" * 64,
    }


def _git_repository(root: Path, canonical: str, node: str) -> PinnedRepository:
    source = root.with_name(f"{root.name}-source")
    bare = root.with_name(f"{root.name}-bare.git")
    source.mkdir()
    (source / "tracked.txt").write_text("tracked\n", encoding="utf-8")
    (source / "nested").mkdir()
    (source / "nested/other.txt").write_text("other\n", encoding="utf-8")
    subprocess.run(["git", "init", "-q"], cwd=source, check=True)
    subprocess.run(["git", "add", "."], cwd=source, check=True)
    subprocess.run(
        [
            "git",
            "-c",
            "user.name=Test",
            "-c",
            "user.email=test@example.invalid",
            "commit",
            "-qm",
            "fixture",
        ],
        cwd=source,
        check=True,
    )
    tip = subprocess.run(
        ["git", "rev-parse", "HEAD"],
        cwd=source,
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()
    subprocess.run(["git", "clone", "-q", "--bare", str(source), str(bare)], check=True)
    subprocess.run(
        ["git", "--git-dir", str(bare), "worktree", "add", "--detach", str(root), tip],
        check=True,
        capture_output=True,
    )
    return PinnedRepository(canonical, node, tip, root, git_snapshot_sha256(root, tip))


def test_union_dedup_alias_selection_and_ready_precedence(tmp_path: Path) -> None:
    ready = _write_ready(
        tmp_path / "ready.parquet",
        [
            {
                "state": "ELIGIBLE",
                "github_node_id": "NODE_READY",
                "requested_identity": "old/repo",
                "canonical_repository": "Org/Canonical",
                "default_branch": "main",
                "pinned_default_tip_sha": "1" * 40,
            },
            {
                "state": "EXCLUDED",
                "github_node_id": "NODE_EXCLUDED",
                "requested_identity": "excluded/repo",
                "canonical_repository": "excluded/repo",
                "default_branch": "main",
                "pinned_default_tip_sha": "2" * 40,
            },
        ],
    )
    static = _static(
        _membership("NODE_READY", "other/alias"),
        _membership("NODE_STATIC", "zeta/repo"),
        _membership("NODE_STATIC", "Alpha/Repo", "q2"),
        _membership("NODE_STATIC", "alpha/repo", "q2"),
    )
    plan = build_initial_repository_plan(ready, static)
    assert [(row.github_node_id, row.requested_repository) for row in plan.requests] == [
        ("NODE_READY", "org/canonical"),
        ("NODE_STATIC", "alpha/repo"),
    ]
    assert plan.ready_node_count == 1
    assert plan.static_node_count == 2
    assert {row.repository_name for row in plan.aliases} == {
        "old/repo",
        "org/canonical",
        "other/alias",
        "alpha/repo",
        "zeta/repo",
    }
    assert {
        "src/sbomtrail/revision/repository_acquisition.py",
        "src/sbomtrail/revision/repository_retrieval.py",
    }.issubset(MATERIALIZER_SOURCE_PATHS)


def test_json_ready_snapshot_filters_excluded_and_requires_valid_state(tmp_path: Path) -> None:
    rows = [
        {
            "state": "ELIGIBLE",
            "github_node_id": "NODE_READY",
            "requested_repository": "org/ready",
            "canonical_repository": "org/ready",
            "default_branch": "main",
            "pinned_tip": "1" * 40,
        },
        {
            "state": "EXCLUDED",
            "github_node_id": "NODE_EXCLUDED",
            "requested_repository": "org/excluded",
            "canonical_repository": "org/excluded",
            "default_branch": "main",
            "pinned_tip": "2" * 40,
        },
    ]
    path = tmp_path / "ready.json"
    path.write_text(
        json.dumps({"schema_version": 1, "repositories": rows}) + "\n",
        encoding="utf-8",
    )
    static = _static(_membership("NODE_STATIC", "org/static"))
    plan = build_initial_repository_plan(path, static)
    assert [row.github_node_id for row in plan.requests] == ["NODE_READY", "NODE_STATIC"]
    assert "NODE_EXCLUDED" not in {row.github_node_id for row in plan.aliases}

    rows[0].pop("state")
    path.write_text(
        json.dumps({"schema_version": 1, "repositories": rows}) + "\n",
        encoding="utf-8",
    )
    with pytest.raises(InitialRepositoryError, match="STATE_REQUIRED"):
        build_initial_repository_plan(path, static)

    rows[0]["state"] = "UNKNOWN"
    path.write_text(
        json.dumps({"schema_version": 1, "repositories": rows}) + "\n",
        encoding="utf-8",
    )
    with pytest.raises(InitialRepositoryError, match="STATE_INVALID"):
        build_initial_repository_plan(path, static)


def test_source_bundle_requires_clean_exact_head_binding(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = tmp_path / "repository"
    root.mkdir()
    source = root / "source.py"
    source.write_text("frozen = True\n", encoding="utf-8")
    subprocess.run(["git", "init", "-q"], cwd=root, check=True)
    subprocess.run(["git", "add", "source.py"], cwd=root, check=True)
    subprocess.run(
        [
            "git",
            "-c",
            "user.name=Test",
            "-c",
            "user.email=test@example.invalid",
            "commit",
            "-qm",
            "fixture",
        ],
        cwd=root,
        check=True,
    )
    monkeypatch.setattr(
        "sbomtrail.revision.initial_repositories.MATERIALIZER_SOURCE_PATHS",
        ("source.py",),
    )
    clean = _source_bundle(root)
    head = subprocess.run(
        ["git", "rev-parse", "HEAD"],
        cwd=root,
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()
    assert clean["code_commit"] == head
    assert clean["files"] == [
        {"path": "source.py", "sha256": hashlib.sha256(source.read_bytes()).hexdigest()}
    ]

    source.write_text("frozen = False\n", encoding="utf-8")
    with pytest.raises(RuntimeError, match="SOURCE_TREE_DIRTY"):
        _source_bundle(root)
    subprocess.run(["git", "restore", "source.py"], cwd=root, check=True)

    untracked = root / "untracked.py"
    untracked.write_text("untracked = True\n", encoding="utf-8")
    monkeypatch.setattr(
        "sbomtrail.revision.initial_repositories.MATERIALIZER_SOURCE_PATHS",
        ("untracked.py",),
    )
    with pytest.raises(RuntimeError, match="SOURCE_TREE_DIRTY"):
        _source_bundle(root)


def test_incomplete_static_run_is_rejected_before_plan(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ready = _write_ready(tmp_path / "ready.parquet", [])

    def reject(**_kwargs: object) -> Any:
        raise DiscoveryDiagnosticError("RUN_NOT_COMPLETE")

    monkeypatch.setattr(
        "sbomtrail.revision.initial_repositories.validate_discovery_run", reject
    )
    with pytest.raises(DiscoveryDiagnosticError, match="RUN_NOT_COMPLETE"):
        validate_and_plan(
            config=object(),
            cache_root=tmp_path / "cache",
            static_run_id="static-run",
            ready_source_snapshot=ready,
        )


def test_disk_preflight_stops_before_acquisition_and_publishes_nothing(
    tmp_path: Path,
) -> None:
    ready = _write_ready(tmp_path / "ready.parquet", [])
    static = _static(_membership("NODE", "org/repo"))
    plan = build_initial_repository_plan(ready, static)
    cache = tmp_path / "git-cache"
    cache.mkdir()
    calls: list[object] = []

    def acquire(*args: object, **kwargs: object) -> CallerAcquisitionBatch:
        calls.append((args, kwargs))
        raise AssertionError("disk preflight must precede acquisition")

    with pytest.raises(InitialRepositoryError, match="INSUFFICIENT_FREE_DISK"):
        materialize_initial_repositories(
            plan=plan,
            static_run=static,
            static_run_id="static-run",
            ready_source_snapshot=ready,
            output_directory=tmp_path / "output",
            work_root=tmp_path / "work",
            token="test-token",
            repository_root=Path.cwd(),
            methodology_path=Path("configs/revision_v1/methodology.yaml"),
            git_cache_root=cache,
            acquirer=acquire,
            disk_usage=lambda _path: SimpleNamespace(free=MINIMUM_FREE_BYTES - 1),
        )
    assert not calls
    assert not (tmp_path / "output").exists()


def test_batch_exact_coverage_is_required_before_publication(tmp_path: Path) -> None:
    ready = _write_ready(tmp_path / "ready.parquet", [])
    static = _static(_membership("NODE_REQUIRED", "org/required"))
    plan = build_initial_repository_plan(ready, static)
    cache = tmp_path / "git-cache"
    cache.mkdir()
    unexpected = _git_repository(tmp_path / "unexpected", "org/unexpected", "NODE_OTHER")

    def acquire(
        _candidates: object, _iteration: object, work: Path, **_kwargs: object
    ) -> CallerAcquisitionBatch:
        work.mkdir(parents=True)
        evidence = work / "acquisition_provenance.json"
        evidence.write_text('{"state":"COMPLETE"}\n', encoding="utf-8")
        return CallerAcquisitionBatch((unexpected,), evidence)

    with pytest.raises(InitialRepositoryError, match="BATCH_NODE_COVERAGE_MISMATCH"):
        materialize_initial_repositories(
            plan=plan,
            static_run=static,
            static_run_id="static-run",
            ready_source_snapshot=ready,
            output_directory=tmp_path / "output",
            work_root=tmp_path / "work",
            token="test-token",
            repository_root=Path.cwd(),
            methodology_path=Path("configs/revision_v1/methodology.yaml"),
            git_cache_root=cache,
            acquirer=acquire,
            disk_usage=lambda _path: SimpleNamespace(free=MINIMUM_FREE_BYTES),
        )
    assert not (tmp_path / "output").exists()


def test_frozen_ready_acquisition_uses_snapshot_pin_without_live_head(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    git_cache = tmp_path / "git-cache"
    checkout_parent = git_cache / "worktrees"
    checkout_parent.mkdir(parents=True)
    seed = _git_repository(tmp_path / "seed", "org/ready", "NODE_READY")
    checkout = checkout_parent / f"cache-key-{seed.pinned_tip}"
    subprocess.run(
        [
            "git",
            "--git-dir",
            str(tmp_path / "seed-bare.git"),
            "worktree",
            "add",
            "--detach",
            str(checkout),
            seed.pinned_tip,
        ],
        check=True,
        capture_output=True,
    )
    acquisition_manifest = tmp_path / "frozen-acquisition.json"
    acquisition_manifest.write_text('{"state":"COMPLETE"}\n', encoding="utf-8")
    observed: list[object] = []

    def acquire(request: Any, **kwargs: object) -> Any:
        from sbomtrail.revision.repository_acquisition import AcquisitionState

        observed.append(request)
        assert request.github_node_id == "NODE_READY"
        assert request.canonical_repository == "org/ready"
        assert request.default_branch == "main"
        assert request.pinned_default_tip_sha == seed.pinned_tip
        assert kwargs["token"] is None
        return SimpleNamespace(
            state=AcquisitionState.COMPLETE,
            resolved_tip=seed.pinned_tip,
            cache_key="cache-key",
            repository_path=tmp_path / "seed-bare.git",
            manifest_path=acquisition_manifest,
        )

    monkeypatch.setattr(
        "sbomtrail.revision.repository_acquisition.acquire_repository", acquire
    )
    monkeypatch.setattr(
        "sbomtrail.revision.repository_acquisition.load_local_git_contract",
        lambda _path: object(),
    )
    monkeypatch.setattr(
        "sbomtrail.revision.repository_acquisition.capture_code_provenance",
        lambda *_args, **_kwargs: SimpleNamespace(payload=lambda: {"schema_version": 3}),
    )
    ready_snapshot = _write_ready(
        tmp_path / "ready.parquet",
        [
            {
                "state": "ELIGIBLE",
                "github_node_id": "NODE_READY",
                "requested_identity": "org/ready",
                "canonical_repository": "org/ready",
                "default_branch": "main",
                "pinned_default_tip_sha": seed.pinned_tip,
                "source_response_record_id": "receipt-ready",
            }
        ],
    )
    batch = acquire_frozen_ready_repositories(
        (
            InitialRepositoryRequest(
                "NODE_READY",
                "org/ready",
                "org/ready",
                "main",
                seed.pinned_tip,
                "receipt-ready",
            ),
        ),
        1,
        tmp_path / "ready-work",
        ready_source_snapshot=ready_snapshot,
        repository_root=Path.cwd(),
        methodology_path=Path("configs/revision_v1/methodology.yaml"),
        git_cache_root=git_cache,
    )
    assert len(observed) == 1
    assert batch.repositories[0].pinned_tip == seed.pinned_tip
    evidence = json.loads(batch.evidence_manifest.read_text())
    assert evidence["source_mode"] == "ready_frozen"
    assert evidence["repository_records"][0]["source_response_record_id"] == "receipt-ready"


def test_mixed_batch_routes_only_static_node_to_live_canonicalization(
    tmp_path: Path,
) -> None:
    ready_repository = _git_repository(
        tmp_path / "ready-repository", "org/ready", "NODE_READY"
    )
    static_repository = _git_repository(
        tmp_path / "static-repository", "org/static", "NODE_STATIC"
    )
    ready_snapshot = _write_ready(
        tmp_path / "ready.parquet",
        [
            {
                "state": "ELIGIBLE",
                "github_node_id": "NODE_READY",
                "requested_identity": "legacy/ready",
                "canonical_repository": "org/ready",
                "default_branch": "main",
                "pinned_default_tip_sha": ready_repository.pinned_tip,
                "source_response_record_id": "receipt-ready",
            }
        ],
    )
    static = _static(
        _membership("NODE_READY", "legacy/ready"),
        _membership("NODE_STATIC", "org/static"),
    )
    plan = build_initial_repository_plan(ready_snapshot, static)
    cache = tmp_path / "git-cache"
    cache.mkdir()
    routed: dict[str, object] = {}
    disk_checks: list[Path] = []

    def frozen(
        requests: tuple[InitialRepositoryRequest, ...],
        _index: int,
        work: Path,
        **_kwargs: object,
    ) -> CallerAcquisitionBatch:
        routed["ready"] = requests
        assert [row.github_node_id for row in requests] == ["NODE_READY"]
        assert requests[0].ready_pinned_tip == ready_repository.pinned_tip
        work.mkdir(parents=True)
        evidence = work / "acquisition_provenance.json"
        evidence.write_text('{"source_mode":"ready_frozen"}\n', encoding="utf-8")
        return CallerAcquisitionBatch((ready_repository,), evidence)

    def live(
        candidates: tuple[tuple[str, str], ...],
        _index: int,
        work: Path,
        **_kwargs: object,
    ) -> CallerAcquisitionBatch:
        routed["live"] = candidates
        assert candidates == (("NODE_STATIC", "org/static"),)
        work.mkdir(parents=True)
        evidence = work / "acquisition_provenance.json"
        evidence.write_text(
            '{"source_mode":"static_live_canonicalized"}\n', encoding="utf-8"
        )
        return CallerAcquisitionBatch((static_repository,), evidence)

    output = tmp_path / "output"
    materialize_initial_repositories(
        plan=plan,
        static_run=static,
        static_run_id="static-run",
        ready_source_snapshot=ready_snapshot,
        output_directory=output,
        work_root=tmp_path / "work",
        token="test-token",
        repository_root=Path.cwd(),
        methodology_path=Path("configs/revision_v1/methodology.yaml"),
        git_cache_root=cache,
        batch_size=10,
        acquirer=live,
        ready_acquirer=frozen,
        disk_usage=lambda path: (
            disk_checks.append(path) or SimpleNamespace(free=MINIMUM_FREE_BYTES)
        ),
        source_bundle_builder=_bundle,
    )
    assert set(routed) == {"ready", "live"}
    assert disk_checks == [cache, cache]
    inventory = json.loads((output / "initial-repositories.json").read_text())
    pins = {row["github_node_id"]: row["pinned_tip"] for row in inventory["repositories"]}
    assert pins["NODE_READY"] == ready_repository.pinned_tip
    aggregate_path = tmp_path / "work/batch-0001/batch-acquisition-provenance.json"
    aggregate = json.loads(aggregate_path.read_text())
    assert [row["source_mode"] for row in aggregate["sources"]] == [
        "ready_frozen",
        "static_live_canonicalized",
    ]


def test_full_pinned_validation_rejects_wrong_tip_and_sparse_checkout(
    tmp_path: Path,
) -> None:
    repository = _git_repository(tmp_path / "repository", "org/repo", "NODE")
    forged = object.__new__(PinnedRepository)
    for field, value in (
        ("canonical_repository", repository.canonical_repository),
        ("github_node_id", repository.github_node_id),
        ("pinned_tip", "0" * 40),
        ("checkout", repository.checkout),
        ("snapshot_sha256", repository.snapshot_sha256),
    ):
        object.__setattr__(forged, field, value)
    with pytest.raises(ValueError, match="Git verification"):
        validate_full_pinned_repository(forged)

    subprocess.run(
        ["git", "sparse-checkout", "init", "--no-cone"],
        cwd=repository.checkout,
        check=True,
    )
    subprocess.run(
        ["git", "sparse-checkout", "set", "tracked.txt"],
        cwd=repository.checkout,
        check=True,
    )
    sparse = PinnedRepository(
        repository.canonical_repository,
        repository.github_node_id,
        repository.pinned_tip,
        repository.checkout,
        repository.snapshot_sha256,
    )
    with pytest.raises(InitialRepositoryError, match="SPARSE_CHECKOUT_PROHIBITED"):
        validate_full_pinned_repository(sparse)


def test_full_pinned_validation_rejects_nonlinked_checkout(tmp_path: Path) -> None:
    root = tmp_path / "standalone"
    root.mkdir()
    (root / "tracked").write_text("value\n", encoding="utf-8")
    subprocess.run(["git", "init", "-q"], cwd=root, check=True)
    subprocess.run(["git", "add", "."], cwd=root, check=True)
    subprocess.run(
        [
            "git",
            "-c",
            "user.name=Test",
            "-c",
            "user.email=test@example.invalid",
            "commit",
            "-qm",
            "fixture",
        ],
        cwd=root,
        check=True,
    )
    tip = subprocess.run(
        ["git", "rev-parse", "HEAD"],
        cwd=root,
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()
    repository = PinnedRepository("org/repo", "NODE", tip, root, git_snapshot_sha256(root, tip))
    with pytest.raises(InitialRepositoryError, match="LINKED_WORKTREE_REQUIRED"):
        validate_full_pinned_repository(repository)


def test_publication_bytes_are_deterministic_and_schema_exact(tmp_path: Path) -> None:
    ready = _write_ready(tmp_path / "ready.parquet", [])
    static = _static(_membership("NODE", "org/repo"))
    plan = build_initial_repository_plan(ready, static)
    repository = _git_repository(tmp_path / "repository", "org/repo", "NODE")
    batch = BatchProvenance(1, ("NODE",), "work/batch/acquisition.json", "e" * 64)
    kwargs = {
        "repositories": (repository,),
        "plan": plan,
        "static_run": static,
        "static_run_id": "static-run",
        "ready_source_snapshot": ready,
        "batches": (batch,),
        "source_bundle": {
            "code_commit": "f" * 40,
            "files": [{"path": "uv.lock", "sha256": "0" * 64}],
            "source_bundle_sha256": "1" * 64,
        },
        "batch_size": 10,
        "minimum_free_bytes": MINIMUM_FREE_BYTES,
    }
    first = build_publication_bytes(**kwargs)
    second = build_publication_bytes(**kwargs)
    assert first == second
    inventory = json.loads(first[0])
    assert set(inventory) == {"schema_version", "repositories"}
    assert set(inventory["repositories"][0]) == {
        "canonical_repository",
        "github_node_id",
        "pinned_tip",
        "checkout",
        "snapshot_sha256",
    }
    manifest = json.loads(first[1])
    assert manifest["initial_repositories_sha256"] == hashlib.sha256(first[0]).hexdigest()
    assert manifest["counts"]["required_union_node_count"] == 1


def test_success_atomically_publishes_both_files(tmp_path: Path) -> None:
    ready = _write_ready(tmp_path / "ready.parquet", [])
    static = _static(_membership("NODE", "org/repo"))
    plan = build_initial_repository_plan(ready, static)
    cache = tmp_path / "git-cache"
    cache.mkdir()
    repository = _git_repository(tmp_path / "repository", "org/repo", "NODE")

    def acquire(
        _candidates: object, _iteration: object, work: Path, **_kwargs: object
    ) -> CallerAcquisitionBatch:
        work.mkdir(parents=True)
        evidence = work / "acquisition_provenance.json"
        evidence.write_text('{"state":"COMPLETE"}\n', encoding="utf-8")
        return CallerAcquisitionBatch((repository,), evidence)

    output = tmp_path / "output"
    inventory = materialize_initial_repositories(
        plan=plan,
        static_run=static,
        static_run_id="static-run",
        ready_source_snapshot=ready,
        output_directory=output,
        work_root=tmp_path / "work",
        token="test-token",
        repository_root=Path.cwd(),
        methodology_path=Path("configs/revision_v1/methodology.yaml"),
        git_cache_root=cache,
        acquirer=acquire,
        disk_usage=lambda _path: SimpleNamespace(free=MINIMUM_FREE_BYTES),
        source_bundle_builder=_bundle,
    )
    assert inventory == output / "initial-repositories.json"
    assert sorted(path.name for path in output.iterdir()) == [
        "initial-repositories.json",
        "initial-repositories.manifest.json",
    ]
    assert not list(tmp_path.glob(".output.*"))


def test_frozen_disk_floor_cannot_be_lowered(tmp_path: Path) -> None:
    ready = _write_ready(tmp_path / "ready.parquet", [])
    static = _static(_membership("NODE", "org/repo"))
    plan = build_initial_repository_plan(ready, static)
    cache = tmp_path / "git-cache"
    cache.mkdir()
    with pytest.raises(InitialRepositoryError, match="DISK_FLOOR_BELOW_FROZEN_MINIMUM"):
        materialize_initial_repositories(
            plan=plan,
            static_run=static,
            static_run_id="static-run",
            ready_source_snapshot=ready,
            output_directory=tmp_path / "output",
            work_root=tmp_path / "work",
            token="test-token",
            repository_root=Path.cwd(),
            methodology_path=Path("configs/revision_v1/methodology.yaml"),
            git_cache_root=cache,
            minimum_free_bytes=MINIMUM_FREE_BYTES - 1,
            acquirer=lambda *_args, **_kwargs: pytest.fail("must not acquire"),
            disk_usage=shutil.disk_usage,
        )
    with pytest.raises(InitialRepositoryError, match="DISK_FLOOR_BELOW_FROZEN_MINIMUM"):
        validate_minimum_free_bytes(MINIMUM_FREE_BYTES - 1)
