from __future__ import annotations

import hashlib
import json
import subprocess
from dataclasses import dataclass
from pathlib import Path
from types import SimpleNamespace

import httpx
import pyarrow as pa
import pyarrow.parquet as pq
import pytest

from sbomtrail.revision.discovery import (
    RecallMembership,
    compare_search_boundaries,
    load_discovery_config,
)
from sbomtrail.revision.discovery_outputs import write_discovery_outputs
from sbomtrail.revision.github_discovery import QueryRetrieval
from sbomtrail.revision.indirect_workflow import StaticWorkflowResolver
from sbomtrail.revision.reverse_composite import (
    AuthenticatedRefResolution,
    CallerAcquisitionBatch,
    CoordinateKind,
    DynamicRunEvidence,
    PinnedRepository,
    VerifiedCoordinate,
    _parse_acquisition_provenance,
    atomic_publish_directory,
    derive_verified_coordinates,
    dynamic_discovery_config,
    dynamic_query_manifest,
    execute_reverse_fixed_point,
    git_snapshot_sha256,
    github_external_ref_resolver_factory,
    pinned_external_loader,
    repository_snapshot_payload,
    validate_fixed_point_composite,
    verify_literal_reverse_callers,
)

REGISTRY = Path("configs/revision_v1/generator_registry.yaml")
METHODOLOGY = Path("configs/revision_v1/methodology.yaml")
DISCOVERY = Path("configs/revision_v1/discovery_queries.yaml")


def _write(root: Path, relative: str, content: str) -> Path:
    path = root / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    return path


def _commit(root: Path) -> str:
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
    return subprocess.run(
        ["git", "rev-parse", "HEAD"],
        cwd=root,
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()


def _repository(root: Path, canonical: str, node: str) -> PinnedRepository:
    tip = _commit(root)
    return PinnedRepository(canonical, node, tip, root, git_snapshot_sha256(root, tip))


def _coordinate(name: str, kind: CoordinateKind) -> VerifiedCoordinate:
    path = ".github/workflows/sbom.yml" if kind is CoordinateKind.REUSABLE_WORKFLOW else ""
    return VerifiedCoordinate(
        kind,
        "org",
        name,
        path,
        f"NODE_{name}",
        "a" * 40,
        path or "action.yml",
        "b" * 64,
        ('{"leaf":"syft"}',),
        "c" * 64,
        "d" * 64,
        "QUALIFYING_STATIC_INVOCATION_CHAIN",
    )


@pytest.mark.parametrize(
    "trigger",
    (
        "on: workflow_call\n",
        "on: [push, workflow_call]\n",
        "on:\n  workflow_call:\n",
    ),
)
def test_derives_scalar_list_and_mapping_workflow_call(trigger: str, tmp_path: Path) -> None:
    _write(
        tmp_path,
        ".github/workflows/reusable.yml",
        trigger + "jobs:\n  sbom:\n    steps:\n      - run: syft scan . -o spdx-json\n",
    )
    _write(
        tmp_path,
        "action.yml",
        "runs:\n  using: composite\n  steps:\n    - shell: bash\n"
        "      run: syft scan . -o spdx-json\n",
    )
    _write(
        tmp_path,
        "nested/action.yaml",
        "runs:\n  using: composite\n  steps:\n    - shell: bash\n      run: cdxgen .\n",
    )
    repository = _repository(tmp_path, "Org/Repo", "NODE")
    result = derive_verified_coordinates(
        (repository,),
        resolver=StaticWorkflowResolver(registry_path=REGISTRY, methodology_path=METHODOLOGY),
        config_sha256="c" * 64,
        source_tree_sha256="d" * 64,
    )
    assert result.complete
    assert {(row.kind, row.path) for row in result.coordinates} == {
        (CoordinateKind.REUSABLE_WORKFLOW, ".github/workflows/reusable.yml"),
        (CoordinateKind.COMPOSITE_ACTION, ""),
        (CoordinateKind.COMPOSITE_ACTION, "nested"),
    }


def test_pinned_repository_rejects_wrong_tip_snapshot_and_dirty_tree(tmp_path: Path) -> None:
    _write(tmp_path, "tracked.txt", "one\n")
    tip = _commit(tmp_path)
    snapshot = git_snapshot_sha256(tmp_path, tip)
    PinnedRepository("org/repo", "NODE", tip, tmp_path, snapshot)
    with pytest.raises(ValueError, match="Git verification"):
        PinnedRepository("org/repo", "NODE", "0" * 40, tmp_path, snapshot)
    with pytest.raises(ValueError, match="snapshot"):
        PinnedRepository("org/repo", "NODE", tip, tmp_path, "e" * 64)
    _write(tmp_path, "tracked.txt", "two\n")
    with pytest.raises(ValueError, match="non-snapshot"):
        PinnedRepository("org/repo", "NODE", tip, tmp_path, snapshot)


def test_dynamic_query_id_hashes_full_kind_and_coordinate() -> None:
    workflow = _coordinate("shared", CoordinateKind.REUSABLE_WORKFLOW)
    action = _coordinate("shared", CoordinateKind.COMPOSITE_ACTION)
    rows = dynamic_query_manifest((workflow, action))
    assert len(rows) == len({row["query_id"] for row in rows}) == 4
    assert [row["extension_family"] for row in rows] == ["yml", "yaml", "yml", "yaml"]
    assert all(len(row["base_query_id"].rsplit("_", 1)[-1]) == 64 for row in rows)
    assert all(
        row["query_id"] == f'{row["base_query_id"]}__path_{row["extension_family"]}'
        for row in rows
    )
    assert all(
        row["query"].endswith(
            f' path:/.github/workflows/*.{row["extension_family"]}'
        )
        for row in rows
    )
    assert rows == dynamic_query_manifest(tuple(reversed((workflow, action))))
    dynamic = dynamic_discovery_config(load_discovery_config(DISCOVERY), (workflow, action))
    assert len(dynamic.queries) == 4
    assert all(query.workflow_path_family for query in dynamic.queries)
    with pytest.raises(ValueError, match="identity"):
        VerifiedCoordinate(
            CoordinateKind.COMPOSITE_ACTION,
            "",
            "repo",
            "",
            "NODE",
            "a" * 40,
            "action.yml",
            "b" * 64,
            ("chain",),
            "c" * 64,
            "d" * 64,
            "reason",
        )


def test_external_composite_caller_requires_target_resolved_chain(tmp_path: Path) -> None:
    target_root = tmp_path / "target"
    target_root.mkdir()
    _write(
        target_root,
        "action.yml",
        "runs:\n  using: composite\n  steps:\n    - shell: bash\n"
        "      run: syft scan . -o spdx-json\n",
    )
    target = _repository(target_root, "org/shared", "TARGET")
    coordinates = derive_verified_coordinates(
        (target,),
        resolver=StaticWorkflowResolver(registry_path=REGISTRY, methodology_path=METHODOLOGY),
        config_sha256="c" * 64,
        source_tree_sha256="d" * 64,
    ).coordinates
    caller_root = tmp_path / "caller"
    caller_root.mkdir()
    _write(
        caller_root,
        ".github/workflows/caller.yml",
        f"jobs:\n  sbom:\n    steps:\n      - uses: org/shared@{target.pinned_tip}\n",
    )
    caller = _repository(caller_root, "org/caller", "CALLER")
    resolver = StaticWorkflowResolver(
        registry_path=REGISTRY,
        methodology_path=METHODOLOGY,
        external_loader=pinned_external_loader((target, caller)),
    )
    result = verify_literal_reverse_callers((caller,), coordinates, resolver=resolver)
    assert result.complete
    assert result.verified[0].coordinate_key == coordinates[0].coordinate_key


@pytest.mark.parametrize("literal_ref", ("v1.2.3", "release/stable"))
def test_pinned_external_loader_resolves_literal_tag_or_branch_with_api_evidence(
    literal_ref: str, tmp_path: Path
) -> None:
    _write(tmp_path, "action.yml", "runs:\n  using: composite\n  steps: []\n")
    repository = _repository(tmp_path, "org/shared", "NODE")
    evidence_manifest = _write(tmp_path, "ref-evidence.json", "{}\n")
    evidence = AuthenticatedRefResolution(
        canonical_repository="org/shared",
        github_node_id="NODE",
        requested_ref=literal_ref,
        resolved_sha=repository.pinned_tip,
        response_record_id="a" * 64,
        response_body_sha256="b" * 64,
        repository=repository,
        evidence_manifest=evidence_manifest,
    )
    observed: list[AuthenticatedRefResolution] = []

    def resolve(canonical: str, requested: str) -> AuthenticatedRefResolution | None:
        assert (canonical, requested) == ("org/shared", literal_ref)
        return evidence

    source = pinned_external_loader(
        (repository,), ref_resolver=resolve, resolution_sink=observed
    )("org/shared", "", literal_ref)
    assert source is not None
    assert source.pinned_sha == repository.pinned_tip
    assert observed == [evidence]


def test_pinned_external_loader_abstains_for_expression_and_unresolved_ref(
    tmp_path: Path,
) -> None:
    _write(tmp_path, "action.yml", "runs:\n  using: composite\n  steps: []\n")
    repository = _repository(tmp_path, "org/shared", "NODE")
    calls: list[tuple[str, str]] = []

    def unresolved(canonical: str, requested: str) -> None:
        calls.append((canonical, requested))
        return None

    loader = pinned_external_loader((repository,), ref_resolver=unresolved)
    assert loader("org/shared", "", "${{ github.ref }}") is None
    assert calls == []
    assert loader("org/shared", "", "missing-tag") is None
    assert calls == [("org/shared", "missing-tag")]


def test_production_ref_adapter_peels_annotated_tag_and_binds_acquired_checkout(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    base_root = tmp_path / "base"
    base_root.mkdir()
    _write(base_root, "action.yml", "runs:\n  using: composite\n  steps: []\n")
    base = _repository(base_root, "org/shared", "NODE")
    tag_object = "1" * 40
    requested = "v1.2.3"
    observed_paths: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        observed_paths.append(request.url.path)
        if request.url.path.endswith(f"/git/ref/heads/{requested}"):
            return httpx.Response(404, json={"message": "not found"}, request=request)
        if request.url.path.endswith(f"/git/ref/tags/{requested}"):
            return httpx.Response(
                200,
                json={"object": {"type": "tag", "sha": tag_object}},
                request=request,
            )
        if request.url.path.endswith(f"/git/tags/{tag_object}"):
            return httpx.Response(
                200,
                json={"object": {"type": "commit", "sha": base.pinned_tip}},
                request=request,
            )
        raise AssertionError(request.url)

    @dataclass(frozen=True)
    class FakeProvenance:
        def payload(self) -> dict[str, object]:
            return {"schema_version": 3}

    monkeypatch.setattr(
        "sbomtrail.revision.repository_acquisition.load_local_git_contract",
        lambda _path: object(),
    )
    monkeypatch.setattr(
        "sbomtrail.revision.repository_acquisition.capture_code_provenance",
        lambda *_args, **_kwargs: FakeProvenance(),
    )
    git_cache = tmp_path / "git-cache"
    checkout = git_cache / "worktrees" / f"cache-key-{base.pinned_tip}"
    checkout.parent.mkdir(parents=True)
    subprocess.run(["git", "clone", "-q", str(base.checkout), str(checkout)], check=True)
    subprocess.run(["git", "-C", str(checkout), "checkout", "-q", base.pinned_tip], check=True)
    acquisition_manifest = tmp_path / "acquisition.json"
    acquisition_manifest.write_text(
        json.dumps(
            {
                "schema_version": 3,
                "state": "COMPLETE",
                "github_node_id": base.github_node_id,
                "canonical_repository": base.canonical_repository,
                "pinned_default_tip_sha": base.pinned_tip,
                "resolved_tip": base.pinned_tip,
            }
        )
        + "\n"
    )

    def acquire(*_args: object, **_kwargs: object) -> SimpleNamespace:
        from sbomtrail.revision.repository_acquisition import AcquisitionState

        return SimpleNamespace(
            state=AcquisitionState.COMPLETE,
            resolved_tip=base.pinned_tip,
            cache_key="cache-key",
            repository_path=tmp_path / "bare.git",
            manifest_path=acquisition_manifest,
        )

    monkeypatch.setattr("sbomtrail.revision.repository_acquisition.acquire_repository", acquire)
    registered: list[PinnedRepository] = []
    resolver = github_external_ref_resolver_factory(
        token="test-token",
        repository_root=Path.cwd(),
        methodology_path=METHODOLOGY,
        git_cache_root=git_cache,
        transport=httpx.MockTransport(handler),
    )(
        tmp_path / "evidence",
        lambda: (base,),
        registered.append,
    )
    resolution = resolver("org/shared", requested)
    assert resolution is not None
    assert resolution.resolved_sha == base.pinned_tip
    assert resolution.requested_ref == requested
    assert registered == [resolution.repository]
    assert observed_paths == [
        f"/repos/org/shared/git/ref/heads/{requested}",
        f"/repos/org/shared/git/ref/tags/{requested}",
        f"/repos/org/shared/git/tags/{tag_object}",
    ]
    evidence = json.loads(resolution.evidence_manifest.read_text())
    assert [row["body_sha256"] for row in evidence["response_receipts"]]
    assert evidence["namespace"] == "tags"


def test_production_ref_adapter_rejects_branch_tag_name_ambiguity(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    base_root = tmp_path / "base"
    base_root.mkdir()
    _write(base_root, "tracked", "value\n")
    base = _repository(base_root, "org/shared", "NODE")

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={"object": {"type": "commit", "sha": base.pinned_tip}},
            request=request,
        )

    monkeypatch.setattr(
        "sbomtrail.revision.repository_acquisition.load_local_git_contract",
        lambda _path: object(),
    )
    monkeypatch.setattr(
        "sbomtrail.revision.repository_acquisition.capture_code_provenance",
        lambda *_args, **_kwargs: object(),
    )
    resolver = github_external_ref_resolver_factory(
        token="test-token",
        repository_root=Path.cwd(),
        methodology_path=METHODOLOGY,
        git_cache_root=tmp_path / "git-cache",
        transport=httpx.MockTransport(handler),
    )(tmp_path / "evidence", lambda: (base,), lambda _repository: None)
    assert resolver("org/shared", "stable") is None


def test_production_ref_adapter_acquires_unknown_canonical_repository(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    upstream_root = tmp_path / "upstream"
    upstream_root.mkdir()
    _write(upstream_root, "action.yml", "runs:\n  using: composite\n  steps: []\n")
    upstream = _repository(upstream_root, "org/shared", "UNKNOWN_NODE")
    observed_paths: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        observed_paths.append(request.url.path)
        if request.url.path == "/repos/legacy/shared":
            return httpx.Response(
                200,
                json={"full_name": "org/shared", "node_id": upstream.github_node_id},
                request=request,
            )
        if request.url.path == "/repos/org/shared/git/ref/heads/stable":
            return httpx.Response(
                200,
                json={"object": {"type": "commit", "sha": upstream.pinned_tip}},
                request=request,
            )
        if request.url.path == "/repos/org/shared/git/ref/tags/stable":
            return httpx.Response(404, json={"message": "not found"}, request=request)
        raise AssertionError(request.url)

    @dataclass(frozen=True)
    class FakeProvenance:
        def payload(self) -> dict[str, object]:
            return {"schema_version": 3}

    monkeypatch.setattr(
        "sbomtrail.revision.repository_acquisition.load_local_git_contract",
        lambda _path: object(),
    )
    monkeypatch.setattr(
        "sbomtrail.revision.repository_acquisition.capture_code_provenance",
        lambda *_args, **_kwargs: FakeProvenance(),
    )
    git_cache = tmp_path / "git-cache"
    checkout = git_cache / "worktrees" / f"cache-key-{upstream.pinned_tip}"
    checkout.parent.mkdir(parents=True)
    subprocess.run(["git", "clone", "-q", str(upstream.checkout), str(checkout)], check=True)
    subprocess.run(["git", "-C", str(checkout), "checkout", "-q", upstream.pinned_tip], check=True)
    acquisition_manifest = tmp_path / "unknown-acquisition.json"
    acquisition_manifest.write_text('{"state":"COMPLETE"}\n', encoding="utf-8")

    def acquire(request: SimpleNamespace, **_kwargs: object) -> SimpleNamespace:
        from sbomtrail.revision.repository_acquisition import AcquisitionState

        assert request.canonical_repository == "org/shared"
        assert request.github_node_id == upstream.github_node_id
        return SimpleNamespace(
            state=AcquisitionState.COMPLETE,
            resolved_tip=upstream.pinned_tip,
            cache_key="cache-key",
            repository_path=tmp_path / "bare.git",
            manifest_path=acquisition_manifest,
        )

    monkeypatch.setattr("sbomtrail.revision.repository_acquisition.acquire_repository", acquire)
    registered: list[PinnedRepository] = []
    resolver = github_external_ref_resolver_factory(
        token="test-token",
        repository_root=Path.cwd(),
        methodology_path=METHODOLOGY,
        git_cache_root=git_cache,
        transport=httpx.MockTransport(handler),
    )(tmp_path / "unknown-evidence", lambda: (), registered.append)
    resolution = resolver("legacy/shared", "stable")
    assert resolution is not None
    assert resolution.requested_repository == "legacy/shared"
    assert resolution.canonical_repository == "org/shared"
    assert resolution.github_node_id == upstream.github_node_id
    assert registered == [resolution.repository]
    assert observed_paths == [
        "/repos/legacy/shared",
        "/repos/org/shared/git/ref/heads/stable",
        "/repos/org/shared/git/ref/tags/stable",
    ]


def _invocation(repository: Path, source: Path, tip: str) -> Path:
    methodology = repository / "configs/revision_v1/methodology.yaml"
    manifest = sorted(
        [
            {"path": source.name, "sha256": hashlib.sha256(source.read_bytes()).hexdigest()},
            {
                "path": "configs/revision_v1/methodology.yaml",
                "sha256": hashlib.sha256(methodology.read_bytes()).hexdigest(),
            },
        ],
        key=lambda item: item["path"],
    )
    path = repository / "invocation.json"
    path.write_text(
        json.dumps(
            {
                "schema_version": 1,
                "authority_mode": "git_checkout",
                "code_commit": tip,
                "source_manifest": manifest,
                "source_tree_sha256": hashlib.sha256(
                    (json.dumps(manifest, sort_keys=True, separators=(",", ":")) + "\n").encode()
                ).hexdigest(),
                "dependency_lock_path": "uv.lock",
                "dependency_lock_sha256": hashlib.sha256(
                    (repository / "uv.lock").read_bytes()
                ).hexdigest(),
            },
            sort_keys=True,
            separators=(",", ":"),
        )
        + "\n",
        encoding="utf-8",
    )
    return path


def _acquisition_fixture(
    root: Path,
    candidates: tuple[tuple[str, str], ...],
    repositories: tuple[PinnedRepository, ...],
    invocation: dict[str, object],
) -> CallerAcquisitionBatch:
    root.mkdir(parents=True, exist_ok=True)
    source_snapshot_sha256 = hashlib.sha256(
        (
            json.dumps(
                [
                    {"github_node_id": node, "requested_repository": requested}
                    for node, requested in candidates
                ],
                sort_keys=True,
                separators=(",", ":"),
            )
            + "\n"
        ).encode()
    ).hexdigest()
    provenance = {
        "schema_version": 3,
        "executing_repository_role": "private_research_workspace",
        "executing_commit": invocation["code_commit"],
        "executed_source_files_sha256": {
            str(item["path"]): str(item["sha256"])
            for item in invocation["source_manifest"]  # type: ignore[union-attr]
        },
        "executed_source_bundle_sha256": invocation["source_tree_sha256"],
        "private_origin_commit": invocation["code_commit"],
        "private_origin_commit_status": "LOCAL_EXECUTING_COMMIT",
        "public_mirror_commit": None,
    }
    methodology_sha256 = next(
        str(item["sha256"])
        for item in invocation["source_manifest"]  # type: ignore[union-attr]
        if item["path"] == "configs/revision_v1/methodology.yaml"
    )
    records = []
    for repository in repositories:
        manifest = root / "git-manifests" / f"{repository.github_node_id}.json"
        manifest.parent.mkdir(parents=True, exist_ok=True)
        manifest.write_text(
            json.dumps(
                {
                    "schema_version": 3,
                    "run_id": "fixture-acquisition",
                    "state": "COMPLETE",
                    "github_node_id": repository.github_node_id,
                    "canonical_repository": repository.canonical_repository,
                    "pinned_default_tip_sha": repository.pinned_tip,
                    "resolved_tip": repository.pinned_tip,
                    "source_snapshot_sha256": source_snapshot_sha256,
                    "methodology_sha256": methodology_sha256,
                    "code_provenance": provenance,
                },
                sort_keys=True,
                separators=(",", ":"),
            )
            + "\n",
            encoding="utf-8",
        )
        records.append(
            {
                "canonical_repository": repository.canonical_repository,
                "github_node_id": repository.github_node_id,
                "pinned_tip": repository.pinned_tip,
                "snapshot_sha256": repository.snapshot_sha256,
                "acquisition_manifest": {
                    "path": manifest.relative_to(root).as_posix(),
                    "sha256": hashlib.sha256(manifest.read_bytes()).hexdigest(),
                },
            }
        )
    inventory = [
        {
            "path": path.relative_to(root).as_posix(),
            "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
        }
        for path in sorted(root.rglob("*"))
        if path.is_file()
    ]
    evidence = root / "acquisition_provenance.json"
    evidence.write_text(
        json.dumps(
            {
                "schema_version": 1,
                "state": "COMPLETE",
                "run_id": "fixture-acquisition",
                "source_snapshot_sha256": source_snapshot_sha256,
                "methodology_sha256": methodology_sha256,
                "code_provenance": provenance,
                "candidate_repositories": [
                    {"github_node_id": node, "requested_repository": requested}
                    for node, requested in candidates
                ],
                "repository_records": sorted(records, key=lambda row: row["github_node_id"]),
                "evidence_inventory": inventory,
                "evidence_inventory_sha256": hashlib.sha256(
                    (json.dumps(inventory, sort_keys=True, separators=(",", ":")) + "\n").encode()
                ).hexdigest(),
            },
            sort_keys=True,
            separators=(",", ":"),
        )
        + "\n",
        encoding="utf-8",
    )
    return CallerAcquisitionBatch(repositories, evidence)


def _rewrite_acquisition_provenance_inventory(path: Path, value: dict[str, object]) -> None:
    for record in value["repository_records"]:  # type: ignore[index]
        reference = record["acquisition_manifest"]  # type: ignore[index]
        child = path.parent / reference["path"]
        reference["sha256"] = hashlib.sha256(child.read_bytes()).hexdigest()
    inventory = [
        {
            "path": child.relative_to(path.parent).as_posix(),
            "sha256": hashlib.sha256(child.read_bytes()).hexdigest(),
        }
        for child in sorted(path.parent.rglob("*"))
        if child.is_file() and child != path
    ]
    value["evidence_inventory"] = inventory
    value["evidence_inventory_sha256"] = hashlib.sha256(
        (json.dumps(inventory, sort_keys=True, separators=(",", ":")) + "\n").encode()
    ).hexdigest()
    path.write_text(
        json.dumps(value, sort_keys=True, separators=(",", ":")) + "\n",
        encoding="utf-8",
    )


def test_acquisition_provenance_rejects_rehashed_snapshot_and_methodology_tamper(
    tmp_path: Path,
) -> None:
    repository_root = tmp_path / "repository"
    repository_root.mkdir()
    _write(repository_root, "tracked", "value\n")
    repository = _repository(repository_root, "org/repository", "NODE")
    source_manifest = [
        {"path": "configs/revision_v1/methodology.yaml", "sha256": "e" * 64},
        {"path": "scientific.py", "sha256": "f" * 64},
    ]
    invocation = {
        "code_commit": "a" * 40,
        "source_manifest": source_manifest,
        "source_tree_sha256": hashlib.sha256(
            (json.dumps(source_manifest, sort_keys=True, separators=(",", ":")) + "\n").encode()
        ).hexdigest(),
    }
    candidates = ((repository.github_node_id, repository.canonical_repository),)
    batch = _acquisition_fixture(tmp_path / "acquisition", candidates, (repository,), invocation)
    kwargs = {
        "candidate_node_ids": (repository.github_node_id,),
        "repositories": repository_snapshot_payload((repository,))["repositories"],
        "source_manifest": source_manifest,
        "source_tree_sha256": invocation["source_tree_sha256"],
    }
    _parse_acquisition_provenance(batch.evidence_manifest, **kwargs)  # type: ignore[arg-type]

    original = batch.evidence_manifest.read_bytes()
    value = json.loads(original)
    value["source_snapshot_sha256"] = "0" * 64
    for manifest in (batch.evidence_manifest.parent / "git-manifests").glob("*.json"):
        child = json.loads(manifest.read_text())
        child["source_snapshot_sha256"] = "0" * 64
        manifest.write_text(json.dumps(child, sort_keys=True, separators=(",", ":")) + "\n")
    _rewrite_acquisition_provenance_inventory(batch.evidence_manifest, value)
    with pytest.raises(RuntimeError, match="SOURCE_SNAPSHOT_HASH"):
        _parse_acquisition_provenance(batch.evidence_manifest, **kwargs)  # type: ignore[arg-type]

    batch.evidence_manifest.write_bytes(original)
    # Restore the child manifest from the authoritative top-level values.
    value = json.loads(original)
    for manifest in (batch.evidence_manifest.parent / "git-manifests").glob("*.json"):
        child = json.loads(manifest.read_text())
        child["source_snapshot_sha256"] = value["source_snapshot_sha256"]
        child["methodology_sha256"] = "0" * 64
        manifest.write_text(json.dumps(child, sort_keys=True, separators=(",", ":")) + "\n")
    value["methodology_sha256"] = "0" * 64
    _rewrite_acquisition_provenance_inventory(batch.evidence_manifest, value)
    with pytest.raises(RuntimeError, match="SOURCE_CLOSURE"):
        _parse_acquisition_provenance(batch.evidence_manifest, **kwargs)  # type: ignore[arg-type]


def test_executor_runs_two_iterations_and_validator_rejects_provenance_tamper(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    source_repository = tmp_path / "source"
    source_repository.mkdir()
    source = _write(source_repository, "scientific.py", "frozen\n")
    _write(
        source_repository,
        "configs/revision_v1/methodology.yaml",
        "methodology_version: sbomtrail-reviewer-redesign-v1.4\n",
    )
    _write(source_repository, "uv.lock", "lock\n")
    source_tip = _commit(source_repository)
    invocation = _invocation(source_repository, source, source_tip)
    invocation_source_tree = json.loads(invocation.read_text())["source_tree_sha256"]

    target_root = tmp_path / "target"
    target_root.mkdir()
    _write(
        target_root,
        ".github/workflows/first.yml",
        "on: workflow_call\njobs:\n  sbom:\n    steps:\n      - run: syft scan . -o spdx-json\n",
    )
    target = _repository(target_root, "org/target", "TARGET")

    caller_one_root = tmp_path / "caller-one"
    caller_one_root.mkdir()
    _write(
        caller_one_root,
        ".github/workflows/second.yml",
        "on: workflow_call\njobs:\n  sbom:\n"
        f"    uses: org/target/.github/workflows/first.yml@{target.pinned_tip}\n",
    )
    caller_one = _repository(caller_one_root, "org/caller-one", "CALLER_ONE")

    caller_two_root = tmp_path / "caller-two"
    caller_two_root.mkdir()
    _write(
        caller_two_root,
        ".github/workflows/caller.yml",
        "jobs:\n  sbom:\n"
        f"    uses: org/caller-one/.github/workflows/second.yml@{caller_one.pinned_tip}\n",
    )
    caller_two = _repository(caller_two_root, "org/caller-two", "CALLER_TWO")
    callers = {1: caller_one, 2: caller_two}
    config = load_discovery_config(DISCOVERY)
    validated_by_run: dict[str, SimpleNamespace] = {}

    def dynamic_runner(dynamic: object, run_id: str, cache_root: Path) -> DynamicRunEvidence:
        query = dynamic.queries[0]  # type: ignore[attr-defined]
        iteration = 1 if "0001" in run_id else 2
        caller = callers[iteration]
        membership = RecallMembership(
            query.query_id,
            query.channel,
            f"{query.query_id}:size-0-0",
            caller.github_node_id,
            ".github/workflows/caller.yml",
            "f" * 40,
            caller.canonical_repository,
            iteration,
        )
        retrieval = QueryRetrieval(
            query.query_id,
            (membership,),
            (),
            (),
            compare_search_boundaries((), ()),
            (),
        )
        manifest = cache_root / "runs" / run_id / "run_manifest.json"
        manifest.parent.mkdir(parents=True)
        manifest.write_text(json.dumps({"run_id": run_id}) + "\n", encoding="utf-8")
        validated_by_run[run_id] = SimpleNamespace(
            run_manifest_sha256=hashlib.sha256(manifest.read_bytes()).hexdigest(),
            queries=(retrieval,),
            identity=SimpleNamespace(
                config_sha256=config.sha256,
                source_tree_sha256=invocation_source_tree,
            ),
        )
        return DynamicRunEvidence(cache_root, run_id, manifest)

    def fake_validate(*, config: object, cache_root: Path, run_id: str) -> SimpleNamespace:
        del config, cache_root
        return validated_by_run[run_id]

    monkeypatch.setattr(
        "sbomtrail.revision.discovery_run_diagnostics.validate_discovery_run", fake_validate
    )
    static = _write(
        tmp_path,
        "static-cache/runs/static-run/run_manifest.json",
        '{"run_id":"static-run"}\n',
    )
    _write(
        tmp_path,
        "static-cache/runs/static-run/receipts/frozen-evidence",
        "receipt\n",
    )
    validated_by_run["static-run"] = SimpleNamespace(
        run_manifest_sha256=hashlib.sha256(static.read_bytes()).hexdigest(),
        queries=(),
        identity=SimpleNamespace(
            run_id="static-run",
            config_sha256=config.sha256,
            source_tree_sha256=invocation_source_tree,
            source_manifest=tuple(
                (str(item["path"]), str(item["sha256"]))
                for item in json.loads(invocation.read_text())["source_manifest"]
            ),
        ),
    )
    ready = _write(
        tmp_path,
        "ready.json",
        json.dumps(
            {
                "schema_version": 1,
                "repositories": [
                    {
                        "github_node_id": target.github_node_id,
                        "requested_identity": target.canonical_repository,
                        "canonical_repository": target.canonical_repository,
                        "pinned_tip": target.pinned_tip,
                    }
                ],
            },
            sort_keys=True,
        )
        + "\n",
    )
    output = tmp_path / "composite-output"
    composite = execute_reverse_fixed_point(
        destination=output,
        static_run_manifest=static,
        ready_source_snapshot=ready,
        initial_repositories=(target,),
        required_initial_node_ids=(target.github_node_id,),
        base_config=config,
        registry_path=REGISTRY,
        methodology_path=METHODOLOGY,
        invocation_path=invocation,
        repository_root=source_repository,
        dynamic_runner=dynamic_runner,
        caller_acquirer=lambda candidates, iteration, work: _acquisition_fixture(
            work,
            candidates,
            (callers[iteration],),
            json.loads(invocation.read_text()),
        ),
    )
    validated = validate_fixed_point_composite(
        composite_manifest=composite,
        evidence_root=output,
        static_run_manifest_sha256=hashlib.sha256(
            (output / "static-cache/runs/static-run/run_manifest.json").read_bytes()
        ).hexdigest(),
        base_config=config,
        repository_root=source_repository,
    )
    assert validated.iteration_count == 2
    assert len(validated.coordinates) == 2
    copied_static_evidence = (
        output / "static-cache/runs/static-run/receipts/frozen-evidence"
    )
    assert copied_static_evidence.read_text() == "receipt\n"
    original_composite_validator = validate_fixed_point_composite

    def output_composite_validator(**kwargs: object) -> object:
        return original_composite_validator(
            **kwargs,  # type: ignore[arg-type]
            repository_root=source_repository,
        )

    monkeypatch.setattr(
        "sbomtrail.revision.discovery_outputs.validate_fixed_point_composite",
        output_composite_validator,
    )
    monkeypatch.setattr(
        "sbomtrail.revision.discovery_outputs.validate_discovery_run",
        fake_validate,
    )
    final_output = tmp_path / "final-discovery-output"
    hashes = write_discovery_outputs(
        destination=final_output,
        config=config,
        cache_root=tmp_path / "static-cache",
        run_id="static-run",
        composite_manifest=composite,
        evidence_root=output,
    )
    assert hashes["candidate_identities.parquet"] == hashlib.sha256(
        (output / "outputs/candidate_identities.parquet").read_bytes()
    ).hexdigest()
    assert (final_output / "candidate_identities.parquet").read_bytes() == (
        output / "outputs/candidate_identities.parquet"
    ).read_bytes()

    iteration_record = output / "iterations/0001/iteration.json"
    original_iteration = iteration_record.read_bytes()
    original_composite = composite.read_bytes()

    def rewrite_iteration(value: dict[str, object]) -> None:
        iteration_record.write_text(json.dumps(value) + "\n", encoding="utf-8")
        composite_value = json.loads(original_composite)
        composite_value["iterations"][0]["sha256"] = hashlib.sha256(
            iteration_record.read_bytes()
        ).hexdigest()
        composite.write_text(json.dumps(composite_value) + "\n", encoding="utf-8")

    child = json.loads(original_iteration)
    child["source_tree_sha256"] = "0" * 64
    rewrite_iteration(child)
    with pytest.raises(RuntimeError, match="TOP_PROVENANCE"):
        validate_fixed_point_composite(
            composite_manifest=composite,
            evidence_root=output,
            static_run_manifest_sha256=hashlib.sha256(
                (output / "static-cache/runs/static-run/run_manifest.json").read_bytes()
            ).hexdigest(),
            base_config=config,
            repository_root=source_repository,
        )

    child = json.loads(original_iteration)
    child["dynamic_run_manifest"]["cache_root"] = "dynamic-cache/alternative-layout"
    rewrite_iteration(child)
    with pytest.raises(RuntimeError, match="CACHE_BINDING"):
        validate_fixed_point_composite(
            composite_manifest=composite,
            evidence_root=output,
            static_run_manifest_sha256=hashlib.sha256(
                (output / "static-cache/runs/static-run/run_manifest.json").read_bytes()
            ).hexdigest(),
            base_config=config,
            repository_root=source_repository,
        )

    verification_record = output / "iterations/0001/verification_ledger.json"
    original_verification = verification_record.read_bytes()
    verification_value = json.loads(original_verification)
    verification_value["unresolved"] = ["forged-unresolved"]
    verification_record.write_text(json.dumps(verification_value) + "\n", encoding="utf-8")
    child = json.loads(original_iteration)
    child["verification_ledger"]["sha256"] = hashlib.sha256(
        verification_record.read_bytes()
    ).hexdigest()
    rewrite_iteration(child)
    with pytest.raises(RuntimeError, match="VERIFICATION_LEDGER_INCOMPLETE"):
        validate_fixed_point_composite(
            composite_manifest=composite,
            evidence_root=output,
            static_run_manifest_sha256=hashlib.sha256(
                (output / "static-cache/runs/static-run/run_manifest.json").read_bytes()
            ).hexdigest(),
            base_config=config,
            repository_root=source_repository,
        )
    verification_record.write_bytes(original_verification)
    iteration_record.write_bytes(original_iteration)
    composite.write_bytes(original_composite)

    original_static_evidence = copied_static_evidence.read_bytes()
    copied_static_evidence.write_bytes(b"tampered\n")
    with pytest.raises(RuntimeError, match="STATIC_RUN_INVENTORY_MISMATCH"):
        validate_fixed_point_composite(
            composite_manifest=composite,
            evidence_root=output,
            static_run_manifest_sha256=hashlib.sha256(
                (output / "static-cache/runs/static-run/run_manifest.json").read_bytes()
            ).hexdigest(),
            base_config=config,
            repository_root=source_repository,
        )
    copied_static_evidence.write_bytes(original_static_evidence)

    acquisition_provenance = (
        output
        / "iterations/0001/acquisition-work/acquisition_provenance.json"
    )
    original_acquisition_provenance = acquisition_provenance.read_bytes()
    acquisition_value = json.loads(original_acquisition_provenance)
    acquisition_value["candidate_repositories"][0]["github_node_id"] = "FORGED_NODE"
    acquisition_provenance.write_text(json.dumps(acquisition_value) + "\n")
    with pytest.raises(RuntimeError, match="COMPOSITE_REFERENCE_HASH_MISMATCH"):
        validate_fixed_point_composite(
            composite_manifest=composite,
            evidence_root=output,
            static_run_manifest_sha256=hashlib.sha256(
                (output / "static-cache/runs/static-run/run_manifest.json").read_bytes()
            ).hexdigest(),
            base_config=config,
            repository_root=source_repository,
        )
    acquisition_provenance.write_bytes(original_acquisition_provenance)

    candidate_ledger = output / "outputs/candidate_identities.parquet"
    original_candidate_ledger = candidate_ledger.read_bytes()
    candidate_rows = pq.read_table(candidate_ledger).to_pylist()
    candidate_rows[0]["canonical_repository"] = "forged/repository"
    record_payload = {
        "github_node_id": candidate_rows[0]["github_node_id"],
        "requested_identity": candidate_rows[0]["requested_identity"],
        "normalized_requested_identity": candidate_rows[0]["normalized_requested_identity"],
        "known_aliases": json.loads(candidate_rows[0]["known_aliases_json"]),
        "canonical_repository": candidate_rows[0]["canonical_repository"],
        "candidate_source_provenance_json": candidate_rows[0][
            "candidate_source_provenance_json"
        ],
    }
    candidate_rows[0]["candidate_record_id"] = hashlib.sha256(
        json.dumps(record_payload, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()
    pq.write_table(
        pa.Table.from_pylist(
            candidate_rows,
            schema=pq.read_schema(candidate_ledger),
        ),
        candidate_ledger,
    )
    forged_composite = json.loads(original_composite)
    forged_composite["outputs"]["candidate_identities.parquet"]["sha256"] = hashlib.sha256(
        candidate_ledger.read_bytes()
    ).hexdigest()
    composite.write_text(json.dumps(forged_composite) + "\n")
    with pytest.raises(RuntimeError, match="CANDIDATE_IDENTITY_RECONCILIATION_FAILED"):
        validate_fixed_point_composite(
            composite_manifest=composite,
            evidence_root=output,
            static_run_manifest_sha256=hashlib.sha256(
                (output / "static-cache/runs/static-run/run_manifest.json").read_bytes()
            ).hexdigest(),
            base_config=config,
            repository_root=source_repository,
        )
    candidate_ledger.write_bytes(original_candidate_ledger)
    composite.write_bytes(original_composite)

    ready_record = output / "ready/snapshot.json"
    original_ready = ready_record.read_bytes()
    forged_ready = json.loads(original_ready)
    forged_ready["repositories"].append(
        {
            "github_node_id": "UNRELATED_NODE",
            "requested_identity": "unrelated/repository",
            "canonical_repository": "unrelated/repository",
            "pinned_tip": "9" * 40,
        }
    )
    ready_record.write_text(json.dumps(forged_ready, sort_keys=True) + "\n")
    forged_composite = json.loads(original_composite)
    forged_composite["ready_source_snapshot"]["sha256"] = hashlib.sha256(
        ready_record.read_bytes()
    ).hexdigest()
    composite.write_text(json.dumps(forged_composite) + "\n")
    with pytest.raises(RuntimeError, match="INITIAL_REPOSITORY_UNIVERSE_MISMATCH"):
        validate_fixed_point_composite(
            composite_manifest=composite,
            evidence_root=output,
            static_run_manifest_sha256=hashlib.sha256(
                (output / "static-cache/runs/static-run/run_manifest.json").read_bytes()
            ).hexdigest(),
            base_config=config,
            repository_root=source_repository,
        )
    ready_record.write_bytes(original_ready)
    composite.write_bytes(original_composite)

    source.write_text("tampered\n", encoding="utf-8")
    with pytest.raises(RuntimeError, match="SOURCE_BLOB_MISMATCH"):
        validate_fixed_point_composite(
            composite_manifest=composite,
            evidence_root=output,
            static_run_manifest_sha256=hashlib.sha256(
                (output / "static-cache/runs/static-run/run_manifest.json").read_bytes()
            ).hexdigest(),
            base_config=config,
            repository_root=source_repository,
        )
    source.write_text("frozen\n", encoding="utf-8")

    invocation_record = output / "provenance/invocation.json"
    tampered = json.loads(invocation_record.read_text())
    tampered["dependency_lock_sha256"] = "0" * 64
    invocation_record.write_text(json.dumps(tampered) + "\n")
    composite_record = json.loads(composite.read_text())
    composite_record["invocation"]["sha256"] = hashlib.sha256(
        invocation_record.read_bytes()
    ).hexdigest()
    composite.write_text(json.dumps(composite_record) + "\n")
    with pytest.raises(RuntimeError, match="LOCK"):
        validate_fixed_point_composite(
            composite_manifest=composite,
            evidence_root=output,
            static_run_manifest_sha256=hashlib.sha256(
                (output / "static-cache/runs/static-run/run_manifest.json").read_bytes()
            ).hexdigest(),
            base_config=config,
            repository_root=source_repository,
        )


def test_directory_atomic_output_is_byte_identical_and_refuses_overwrite(
    tmp_path: Path,
) -> None:
    files = {"a.json": b'{"a":1}\n', "nested/b.txt": b"stable\n"}
    first = atomic_publish_directory(tmp_path / "first", files)
    second = atomic_publish_directory(tmp_path / "second", files)
    assert first == second
    assert (tmp_path / "first" / "a.json").read_bytes() == (
        tmp_path / "second" / "a.json"
    ).read_bytes()
    with pytest.raises(RuntimeError, match="already exists"):
        atomic_publish_directory(tmp_path / "first", files)
