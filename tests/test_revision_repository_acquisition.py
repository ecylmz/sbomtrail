from __future__ import annotations

import hashlib
import json
import os
import subprocess
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from sbomtrail.revision.repository_acquisition import (
    ACQUISITION_PROVENANCE_SCHEMA_VERSION,
    PRIVATE_RESEARCH_WORKSPACE_ROLE,
    PUBLIC_MIRROR_REPOSITORY_ROLE,
    AcquisitionFailure,
    AcquisitionState,
    CodeProvenance,
    CodeProvenanceError,
    CodeProvenanceFailure,
    EvidencePathError,
    RepositoryAcquisitionRequest,
    SourceFileHash,
    acquire_repository,
    capture_code_provenance,
    code_provenance_from_payload,
    load_local_git_contract,
    node_cache_key,
    validate_run_id,
    verify_recorded_code_provenance,
    write_acquisition_run_summary,
)

CODE_COMMIT = "a" * 40


def _provenance() -> CodeProvenance:
    files = (SourceFileHash("scientific.py", "b" * 64),)
    bundle = hashlib.sha256(b'{"scientific.py":"' + b"b" * 64 + b'"}\n').hexdigest()
    return CodeProvenance(
        schema_version=ACQUISITION_PROVENANCE_SCHEMA_VERSION,
        executing_repository_role=PRIVATE_RESEARCH_WORKSPACE_ROLE,
        executing_commit=CODE_COMMIT,
        executed_source_files=files,
        executed_source_bundle_sha256=bundle,
        private_origin_commit=CODE_COMMIT,
        public_mirror_commit=None,
    )


class _Clock:
    def __init__(self) -> None:
        self.value = datetime(2026, 8, 13, tzinfo=UTC)

    def __call__(self) -> datetime:
        self.value += timedelta(microseconds=1)
        return self.value


def _git(*arguments: str, cwd: Path | None = None, env: dict[str, str] | None = None) -> str:
    completed = subprocess.run(
        ["git", *arguments],
        cwd=cwd,
        env=env,
        check=True,
        capture_output=True,
        text=True,
    )
    return completed.stdout.strip()


def _remote_fixture(tmp_path: Path) -> tuple[Path, str, str, int]:
    work = tmp_path / "work"
    remote = tmp_path / "remote.git"
    _git("init", "--initial-branch=main", str(work))
    environment = os.environ.copy()
    environment.update(
        {
            "GIT_AUTHOR_NAME": "Test Author",
            "GIT_AUTHOR_EMAIL": "author@example.test",
            "GIT_COMMITTER_NAME": "Test Committer",
            "GIT_COMMITTER_EMAIL": "committer@example.test",
        }
    )
    (work / "README.md").write_text("first\n")
    _git("add", "README.md", cwd=work, env=environment)
    _git("commit", "-m", "first", cwd=work, env=environment)
    (work / "README.md").write_text("second\n")
    _git("add", "README.md", cwd=work, env=environment)
    _git("commit", "-m", "second", cwd=work, env=environment)
    tip = _git("rev-parse", "HEAD", cwd=work)
    blob = _git("rev-parse", "HEAD:README.md", cwd=work)
    commit_count = int(_git("rev-list", "--count", "HEAD", cwd=work))
    _git("clone", "--bare", str(work), str(remote))
    _git("config", "uploadpack.allowFilter", "true", cwd=remote)
    _git("config", "uploadpack.allowAnySHA1InWant", "true", cwd=remote)
    return remote, tip, blob, commit_count


def _request(remote: Path, tip: str, blob: str) -> RepositoryAcquisitionRequest:
    return RepositoryAcquisitionRequest(
        github_node_id="R_fixture_node",
        canonical_repository="fixture/example",
        default_branch="main",
        pinned_default_tip_sha=tip,
        remote_url=remote.as_uri(),
        required_examined_object_oids=(blob,),
    )


def _generator_fixture(tmp_path: Path) -> tuple[Path, str]:
    root = tmp_path / "generator"
    _git("init", "--initial-branch=main", str(root))
    environment = os.environ.copy()
    environment.update(
        {
            "GIT_AUTHOR_NAME": "Test Author",
            "GIT_AUTHOR_EMAIL": "author@example.test",
            "GIT_COMMITTER_NAME": "Test Committer",
            "GIT_COMMITTER_EMAIL": "committer@example.test",
        }
    )
    (root / "scientific.py").write_text("VALUE = 1\n")
    _git("add", "scientific.py", cwd=root, env=environment)
    _git("commit", "-m", "freeze source", cwd=root, env=environment)
    return root, _git("rev-parse", "HEAD", cwd=root)


def test_contract_and_node_cache_key_follow_frozen_methodology() -> None:
    path = Path("configs/revision_v1/methodology.yaml")
    contract = load_local_git_contract(path)
    assert contract.methodology_sha256 == hashlib.sha256(path.read_bytes()).hexdigest()
    assert contract.access_profile == "public_unauthenticated_only"
    assert contract.bare is True
    assert contract.shallow is False
    assert contract.single_branch is True
    assert contract.partial_filter == "blob:none"
    assert contract.fetch_exact_pinned_tip is True
    assert node_cache_key("R_fixture_node") == hashlib.sha256(b"R_fixture_node").hexdigest()


def test_run_id_and_tip_are_rejected_before_path_or_repository_mutation(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="run_id must match"):
        validate_run_id("../escape")
    request = RepositoryAcquisitionRequest(
        github_node_id="R_invalid",
        canonical_repository="fixture/invalid",
        default_branch="main",
        pinned_default_tip_sha="A" * 40,
        remote_url="https://github.com/fixture/invalid.git",
    )
    with pytest.raises(ValueError, match="lowercase 40-character"):
        acquire_repository(
            request,
            cache_root=tmp_path / "cache",
            run_id="valid-run",
            contract=load_local_git_contract(Path("configs/revision_v1/methodology.yaml")),
            source_snapshot_sha256="a" * 64,
            code_provenance=_provenance(),
        )
    assert not (tmp_path / "cache").exists()


def test_code_provenance_requires_existing_clean_commit(tmp_path: Path) -> None:
    root, commit = _generator_fixture(tmp_path)
    provenance = capture_code_provenance(
        root,
        ("scientific.py",),
        executing_repository_role=PUBLIC_MIRROR_REPOSITORY_ROLE,
        code_commit=commit,
    )
    assert provenance.executing_commit == commit
    assert provenance.executing_repository_role == PUBLIC_MIRROR_REPOSITORY_ROLE
    assert provenance.public_mirror_commit == commit
    assert provenance.private_origin_commit is None
    with pytest.raises(CodeProvenanceError) as missing:
        capture_code_provenance(
            root,
            ("scientific.py",),
            executing_repository_role=PUBLIC_MIRROR_REPOSITORY_ROLE,
            code_commit="f" * 40,
        )
    assert missing.value.reason is CodeProvenanceFailure.COMMIT_NOT_FOUND
    (root / "scientific.py").write_text("VALUE = 2\n")
    with pytest.raises(CodeProvenanceError) as dirty:
        capture_code_provenance(
            root,
            ("scientific.py",),
            executing_repository_role=PUBLIC_MIRROR_REPOSITORY_ROLE,
            code_commit=commit,
        )
    assert dirty.value.reason is CodeProvenanceFailure.SOURCE_TREE_DIRTY


def test_recorded_source_hash_tamper_is_rejected(tmp_path: Path) -> None:
    root, commit = _generator_fixture(tmp_path)
    provenance = capture_code_provenance(
        root,
        ("scientific.py",),
        executing_repository_role=PUBLIC_MIRROR_REPOSITORY_ROLE,
        code_commit=commit,
    )
    payload = provenance.payload()
    payload["executed_source_files_sha256"] = {"scientific.py": "0" * 64}
    payload["executed_source_bundle_sha256"] = hashlib.sha256(
        b'{"scientific.py":"' + b"0" * 64 + b'"}\n'
    ).hexdigest()
    tampered = code_provenance_from_payload(payload)
    with pytest.raises(CodeProvenanceError) as error:
        verify_recorded_code_provenance(root, tampered, expected_paths=("scientific.py",))
    assert error.value.reason is CodeProvenanceFailure.SOURCE_HASH_MISMATCH


def test_provenance_rejects_noncanonical_hash_and_inconsistent_public_commit() -> None:
    payload = _provenance().payload()
    payload["executed_source_files_sha256"] = {"scientific.py": "G" * 64}
    with pytest.raises(CodeProvenanceError) as invalid_hash:
        code_provenance_from_payload(payload)
    assert invalid_hash.value.reason is CodeProvenanceFailure.SOURCE_HASH_MISMATCH

    payload = _provenance().payload()
    payload["executing_repository_role"] = PUBLIC_MIRROR_REPOSITORY_ROLE
    payload["public_mirror_commit"] = "c" * 40
    with pytest.raises(CodeProvenanceError) as invented_revision:
        code_provenance_from_payload(payload)
    assert invented_revision.value.reason is CodeProvenanceFailure.INVALID_SOURCE_PATH


def test_symlinked_cache_root_is_rejected_before_acquisition(tmp_path: Path) -> None:
    remote, tip, blob, _ = _remote_fixture(tmp_path)
    real_cache = tmp_path / "real-cache"
    real_cache.mkdir()
    linked_cache = tmp_path / "linked-cache"
    linked_cache.symlink_to(real_cache, target_is_directory=True)
    with pytest.raises(EvidencePathError, match="cache root is a symlink"):
        acquire_repository(
            _request(remote, tip, blob),
            cache_root=linked_cache,
            run_id="symlink-run",
            contract=load_local_git_contract(Path("configs/revision_v1/methodology.yaml")),
            source_snapshot_sha256="a" * 64,
            code_provenance=_provenance(),
            now=_Clock(),
        )
    assert not any(real_cache.iterdir())


def test_exact_tip_acquisition_is_complete_immutable_and_resumable(tmp_path: Path) -> None:
    remote, tip, blob, expected_commit_count = _remote_fixture(tmp_path)
    contract = load_local_git_contract(Path("configs/revision_v1/methodology.yaml"))
    cache = tmp_path / "cache"
    secret = "token-that-must-never-persist"
    first = acquire_repository(
        _request(remote, tip, blob),
        cache_root=cache,
        run_id="fixture-run",
        contract=contract,
        source_snapshot_sha256="a" * 64,
        code_provenance=_provenance(),
        token=secret,
        now=_Clock(),
    )
    assert first.state is AcquisitionState.COMPLETE
    assert first.failure_reason is None
    assert first.resolved_tip == tip
    assert first.ancestry_commit_count == expected_commit_count
    assert all(first.checks.values())
    assert {item.object_type for item in first.examined_objects} >= {"blob", "commit", "tree"}
    assert _git("rev-parse", "--is-bare-repository", cwd=first.repository_path) == "true"
    assert _git("rev-parse", "--is-shallow-repository", cwd=first.repository_path) == "false"
    assert _git("rev-parse", first.pinned_ref, cwd=first.repository_path) == tip
    config = (first.repository_path / "config").read_text()
    assert "promisor = true" in config
    assert "partialclonefilter = blob:none" in config
    stored_text = b"".join(
        path.read_bytes()
        for path in cache.rglob("*")
        if path.is_file() and path.name.endswith((".json", "config"))
    )
    assert secret.encode() not in stored_text

    snapshot = tmp_path / "repository_snapshot.parquet"
    snapshot.write_bytes(b"fixture snapshot")
    summary_path = cache / "runs" / "fixture-run" / "summary.json"
    summary_sha = write_acquisition_run_summary(
        summary_path,
        cache_root=cache,
        run_id="fixture-run",
        contract=contract,
        source_snapshot_path=snapshot,
        code_provenance=_provenance(),
        results=(first,),
    )
    summary = json.loads(summary_path.read_text())
    assert summary["state_counts"] == {"COMPLETE": 1}
    assert not Path(summary["manifests"][0]["manifest_path"]).is_absolute()
    assert summary_sha == hashlib.sha256(summary_path.read_bytes()).hexdigest()

    # A frozen checkpoint is sufficient to resume even if the source later vanishes.
    remote.rename(tmp_path / "remote-moved.git")
    second = acquire_repository(
        _request(remote, tip, blob),
        cache_root=cache,
        run_id="fixture-run",
        contract=contract,
        source_snapshot_sha256="a" * 64,
        code_provenance=_provenance(),
        token=secret,
        now=_Clock(),
    )
    assert second.resumed is True
    assert second.manifest_sha256 == first.manifest_sha256
    assert second.state is AcquisitionState.COMPLETE


def test_missing_required_examined_object_is_indeterminate(tmp_path: Path) -> None:
    remote, tip, _, _ = _remote_fixture(tmp_path)
    contract = load_local_git_contract(Path("configs/revision_v1/methodology.yaml"))
    request = RepositoryAcquisitionRequest(
        github_node_id="R_missing_object",
        canonical_repository="fixture/missing",
        default_branch="main",
        pinned_default_tip_sha=tip,
        remote_url=remote.as_uri(),
        required_examined_object_oids=("f" * 40,),
    )
    result = acquire_repository(
        request,
        cache_root=tmp_path / "cache",
        run_id="missing-object",
        contract=contract,
        source_snapshot_sha256="b" * 64,
        code_provenance=_provenance(),
        now=_Clock(),
    )
    assert result.state is AcquisitionState.INDETERMINATE
    assert result.failure_reason is AcquisitionFailure.REQUIRED_OBJECT_MISSING
    manifest = json.loads(result.manifest_path.read_text())
    assert manifest["failure_reason"] == "REQUIRED_OBJECT_MISSING"
    assert manifest["credential_persistence"] is False


def test_shallow_cache_is_indeterminate_and_preserves_completed_check_state(
    tmp_path: Path,
) -> None:
    remote, tip, blob, _ = _remote_fixture(tmp_path)
    contract = load_local_git_contract(Path("configs/revision_v1/methodology.yaml"))
    cache = tmp_path / "cache"
    complete = acquire_repository(
        _request(remote, tip, blob),
        cache_root=cache,
        run_id="complete-run",
        contract=contract,
        source_snapshot_sha256="c" * 64,
        code_provenance=_provenance(),
        now=_Clock(),
    )
    (complete.repository_path / "shallow").write_text(f"{tip}\n")
    result = acquire_repository(
        _request(remote, tip, blob),
        cache_root=cache,
        run_id="shallow-run",
        contract=contract,
        source_snapshot_sha256="c" * 64,
        code_provenance=_provenance(),
        now=_Clock(),
    )
    assert result.state is AcquisitionState.INDETERMINATE
    assert result.failure_reason is AcquisitionFailure.SHALLOW_REPOSITORY
    assert result.checks["pinned_tip_resolves"] is True
    assert result.checks["is_shallow_repository_is_false"] is False


def test_relative_cache_root_uses_one_canonical_provenance_root(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    remote, tip, blob, _ = _remote_fixture(tmp_path)
    monkeypatch.chdir(tmp_path)
    result = acquire_repository(
        _request(remote, tip, blob),
        cache_root=Path("relative-cache"),
        run_id="relative-root",
        contract=load_local_git_contract(
            Path(__file__).resolve().parents[1] / "configs/revision_v1/methodology.yaml"
        ),
        source_snapshot_sha256="d" * 64,
        code_provenance=_provenance(),
        now=_Clock(),
    )
    manifest = json.loads(result.manifest_path.read_text())
    assert result.state is AcquisitionState.COMPLETE
    assert manifest["repository_path"].startswith("repositories/")
    assert not Path(manifest["repository_path"]).is_absolute()
