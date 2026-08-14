from __future__ import annotations

import hashlib
import json
import os
import subprocess
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx
import pytest

from sbomtrail.revision.discovery import compare_search_boundaries, load_discovery_config
from sbomtrail.revision.github_discovery import (
    DISCOVERY_SOURCE_PATHS,
    DiscoveryCheckpointStore,
    DiscoveryRunIdentity,
    ExclusiveDiscoveryRunLock,
    GitHubCodeSearchClient,
    GitHubDiscoveryOrchestrator,
    ImmutableResponseCache,
    QueryRetrieval,
    ReceiptContext,
    RetrievalFailure,
    RetrievalFailureKind,
)

CONFIG = Path("configs/revision_v1/discovery_queries.yaml")
TOKEN = "test-token-must-never-be-persisted"


def _store(tmp_path: Path, config: Any, run_id: str = "unit-run") -> DiscoveryCheckpointStore:
    rows = tuple(
        (
            path,
            config.sha256
            if path == "configs/revision_v1/discovery_queries.yaml"
            else hashlib.sha256(path.encode()).hexdigest(),
        )
        for path in DISCOVERY_SOURCE_PATHS
    )
    encoded = (
        json.dumps(
            [{"path": path, "sha256": digest} for path, digest in rows],
            sort_keys=True,
            separators=(",", ":"),
        ).encode()
        + b"\n"
    )
    identity = DiscoveryRunIdentity(
        run_id,
        config.sha256,
        tuple(query.query_id for query in config.queries),
        rows,
        hashlib.sha256(encoded).hexdigest(),
    )
    store = DiscoveryCheckpointStore(
        tmp_path / "cache" / "runs" / run_id / "checkpoints", config.sha256, identity
    )
    store.record_invocation(
        code_commit="a" * 40,
        dependency_lock_sha256="b" * 64,
        api_version=config.github_api_version,
    )
    return store


def test_live_cache_lock_rejects_concurrent_writer(tmp_path: Path) -> None:
    with (
        ExclusiveDiscoveryRunLock(tmp_path),
        pytest.raises(RuntimeError, match="another live discovery process"),
        ExclusiveDiscoveryRunLock(tmp_path),
    ):
        raise AssertionError("second writer must not enter")
    with ExclusiveDiscoveryRunLock(tmp_path):
        assert json.loads((tmp_path / ".execute.lock").read_text())["pid"] > 0


def _item(repository: str, suffix: str) -> dict[str, Any]:
    return {
        "repository": {
            "node_id": repository,
            "full_name": f"owner/{repository.lower()}",
            "id": int(repository.removeprefix("R")),
        },
        "path": f".github/workflows/{suffix}.yml",
        "sha": suffix * 40,
    }


class _Clock:
    def __init__(self) -> None:
        self.value = datetime(2026, 8, 13, tzinfo=UTC)

    def __call__(self) -> datetime:
        self.value += timedelta(microseconds=1)
        return self.value


def test_dry_run_is_network_free_and_covers_frozen_queries() -> None:
    config = load_discovery_config(CONFIG)
    plan = GitHubDiscoveryOrchestrator(config, None).dry_run()
    assert plan.network_requests_made == 0
    assert plan.config_sha256 == config.sha256
    assert tuple(row.query_id for row in plan.queries) == tuple(
        row.query_id for row in config.queries
    )
    assert all(row.initial_partition.minimum == 0 for row in plan.queries)
    assert all(row.initial_partition.maximum == 393_215 for row in plan.queries)


def test_amended_config_cannot_resume_an_old_config_identity(tmp_path: Path) -> None:
    amended = load_discovery_config(CONFIG)
    old_identity = replace(amended, sha256="0" * 64)
    store = _store(tmp_path, old_identity, run_id="old-run")
    with pytest.raises(RuntimeError, match="checkpoint store/config mismatch"):
        GitHubDiscoveryOrchestrator(amended, None, store)


def test_client_retries_rate_limit_and_persists_credential_free_raw_records(
    tmp_path: Path,
) -> None:
    requests: list[httpx.Request] = []
    sleeps: list[float] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        if len(requests) == 1:
            return httpx.Response(429, headers={"Retry-After": "7"}, json={"message": "wait"})
        return httpx.Response(
            200,
            headers={"ETag": '"frozen-etag"'},
            json={"total_count": 0, "incomplete_results": False, "items": []},
        )

    cache = ImmutableResponseCache(tmp_path)
    with GitHubCodeSearchClient(
        token=TOKEN,
        api_version="2026-03-10",
        cache=cache,
        retry_schedule_seconds=(1, 2),
        transport=httpx.MockTransport(handler),
        sleep=sleeps.append,
        now=_Clock(),
    ) as client:
        response = client.get_json(
            "/search/code",
            {"q": '"syft"', "per_page": 100, "page": 1},
            query_id="q1",
            partition_id="q1:unpartitioned",
            page=1,
        )

    assert response.status_code == 200
    assert response.etag == '"frozen-etag"'
    assert sleeps == [7.0]
    assert len(requests) == 2
    assert all(request.headers["Authorization"] == f"Bearer {TOKEN}" for request in requests)
    assert all(request.headers["X-GitHub-Api-Version"] == "2026-03-10" for request in requests)
    manifests = sorted((tmp_path / "requests").glob("*.json"))
    raw = sorted((tmp_path / "raw").glob("*.body"))
    assert len(manifests) == len(raw) == 2
    persisted = b"".join(path.read_bytes() for path in [*manifests, *raw])
    assert TOKEN.encode() not in persisted
    manifest = json.loads(manifests[-1].read_text(encoding="utf-8"))
    assert len(manifest["body_sha256"]) == 64
    assert "Authorization" not in manifest["request_headers"]
    assert manifest["response"]["etag"] in {None, '"frozen-etag"'}


def test_v4_receipt_pair_is_not_partially_published_on_rename_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cache = ImmutableResponseCache(tmp_path / "run")
    request = httpx.Request("GET", "https://api.github.com/search/code")
    response = httpx.Response(
        200,
        request=request,
        json={"total_count": 0, "incomplete_results": False, "items": []},
    )
    monkeypatch.setattr(os, "rename", lambda *_: (_ for _ in ()).throw(OSError("crash")))
    context = ReceiptContext("attempt", "a" * 64, "q", "q:unpartitioned", "START_PROBE", 1, 0)
    event_id = cache.begin_request(
        context=context,
        transport_attempt=0,
        method="GET",
        url="https://api.github.com/search/code",
        request_parameters={"q": "q", "per_page": 100, "page": 1},
    )
    with pytest.raises(OSError, match="crash"):
        cache.store(
            method="GET",
            url="https://api.github.com/search/code",
            request_parameters={"q": "q", "per_page": 100, "page": 1},
            api_version="2026-03-10",
            started_at=datetime(2026, 8, 13, tzinfo=UTC),
            completed_at=datetime(2026, 8, 13, tzinfo=UTC),
            response=response,
            context=context,
            wal_event_id=event_id,
        )
    assert list((tmp_path / "run" / "receipts").iterdir()) == []
    staged = list((tmp_path / "run" / "staging").glob("*/*/*"))
    assert len(staged) == 1
    rows = tuple((path.name, path.read_bytes()) for path in sorted(staged[0].iterdir()))
    assert {name for name, _ in rows} == {"body", "manifest.json"}


def test_orchestrator_bisects_to_one_page_leaves_and_never_requests_page_two(
    tmp_path: Path,
) -> None:
    base = load_discovery_config(CONFIG)
    query = base.queries[0]
    config = replace(
        base,
        per_page=1,
        result_cap=1_000,
        minimum_file_size=0,
        maximum_file_size=1,
        queries=(query,),
        query_by_id={query.query_id: query},
        retry_schedule_seconds=(0,),
        maximum_retries=1,
    )
    calls: list[tuple[str, int]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        search = request.url.params["q"]
        page = int(request.url.params["page"])
        calls.append((search, page))
        if "size:0..1" in search:
            payload = {"total_count": 2, "incomplete_results": False, "items": []}
        elif "size:0..0" in search:
            payload = {
                "total_count": 1,
                "incomplete_results": False,
                "items": [_item("R1", "a")],
            }
        elif "size:1..1" in search:
            payload = {
                "total_count": 1,
                "incomplete_results": False,
                "items": [_item("R2", "b")],
            }
        else:
            payload = {"total_count": 2, "incomplete_results": False, "items": []}
        return httpx.Response(200, headers={"ETag": '"stable"'}, json=payload)

    with GitHubCodeSearchClient(
        token=TOKEN,
        api_version=config.github_api_version,
        cache=ImmutableResponseCache(tmp_path / "cache" / "runs" / "unit-run"),
        retry_schedule_seconds=config.retry_schedule_seconds,
        transport=httpx.MockTransport(handler),
        sleep=lambda _: None,
        now=_Clock(),
    ) as client:
        result = GitHubDiscoveryOrchestrator(config, client, _store(tmp_path, config)).run()

    assert result.complete
    assert result.diagnostics.unique_repository_count == 2
    assert len(result.diagnostics.memberships) == 2
    assert {row.partition_id for row in result.diagnostics.memberships} == {
        f"{query.query_id}:size-0-0",
        f"{query.query_id}:size-1-1",
    }
    assert all(page == 1 for _, page in calls)
    assert len(calls) == 8
    assert all("size:0..0" in calls[index][0] or "size:1..1" in calls[index][0] for index in (6, 7))


def test_orchestrator_marks_start_end_content_drift_incomplete(tmp_path: Path) -> None:
    base = load_discovery_config(CONFIG)
    query = base.queries[0]
    config = replace(
        base,
        queries=(query,),
        query_by_id={query.query_id: query},
        retry_schedule_seconds=(0,),
        maximum_retries=1,
    )
    call_count = 0

    def handler(_: httpx.Request) -> httpx.Response:
        nonlocal call_count
        call_count += 1
        item = _item("R1", "b" if call_count == 3 else "a")
        return httpx.Response(
            200,
            json={"total_count": 1, "incomplete_results": False, "items": [item]},
        )

    with GitHubCodeSearchClient(
        token=TOKEN,
        api_version=config.github_api_version,
        cache=ImmutableResponseCache(tmp_path / "cache" / "runs" / "unit-run"),
        retry_schedule_seconds=config.retry_schedule_seconds,
        transport=httpx.MockTransport(handler),
        sleep=lambda _: None,
        now=_Clock(),
    ) as client:
        result = GitHubDiscoveryOrchestrator(config, client, _store(tmp_path, config)).run()

    assert not result.complete
    assert result.queries[0].drift.classification == "SOURCE_DRIFT_INCOMPLETE"
    assert [failure.kind for failure in result.failures] == ["SOURCE_DRIFT"]


def test_orchestrator_fails_closed_on_workflow_query_scope_violation(tmp_path: Path) -> None:
    base = load_discovery_config(CONFIG)
    queries = (
        base.query_by_id["wf_anchore_action__path_yml"],
        base.query_by_id["wf_anchore_action__path_yaml"],
    )
    config = replace(
        base,
        queries=queries,
        query_by_id={query.query_id: query for query in queries},
        retry_schedule_seconds=(0,),
        maximum_retries=1,
    )

    def handler(request: httpx.Request) -> httpx.Response:
        item = _item("R1", "invalid")
        if "*.yaml" in request.url.params["q"]:
            item["path"] = ".github/workflows/nested/invalid.yaml"
        return httpx.Response(
            200,
            json={"total_count": 1, "incomplete_results": False, "items": [item]},
        )

    store = _store(tmp_path, config)
    with GitHubCodeSearchClient(
        token=TOKEN,
        api_version=config.github_api_version,
        cache=ImmutableResponseCache(tmp_path / "cache" / "runs" / "unit-run"),
        retry_schedule_seconds=config.retry_schedule_seconds,
        transport=httpx.MockTransport(handler),
        sleep=lambda _: None,
        now=_Clock(),
    ) as client:
        result = GitHubDiscoveryOrchestrator(config, client, store).run()

    assert not result.complete
    assert [failure.kind for failure in result.failures] == ["QUERY_SCOPE_VIOLATION"]
    assert result.queries[0].complete
    assert not result.queries[1].complete
    assert not store.finalized
    assert not (store.run_root / "run_manifest.json").exists()


def test_one_byte_partition_over_page_cap_fails_closed(tmp_path: Path) -> None:
    base = load_discovery_config(CONFIG)
    query = base.queries[0]
    config = replace(
        base,
        per_page=1,
        minimum_file_size=7,
        maximum_file_size=7,
        queries=(query,),
        query_by_id={query.query_id: query},
        retry_schedule_seconds=(0,),
        maximum_retries=1,
    )

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={
                "total_count": 2,
                "incomplete_results": False,
                "items": [_item("R1", "a")],
            },
        )

    with GitHubCodeSearchClient(
        token=TOKEN,
        api_version=config.github_api_version,
        cache=ImmutableResponseCache(tmp_path / "cache" / "runs" / "unit-run"),
        retry_schedule_seconds=config.retry_schedule_seconds,
        transport=httpx.MockTransport(handler),
        sleep=lambda _: None,
        now=_Clock(),
    ) as client:
        result = GitHubDiscoveryOrchestrator(config, client, _store(tmp_path, config)).run()

    assert not result.complete
    assert any(failure.kind == "CAP_COLLISION" for failure in result.failures)


def test_complete_query_checkpoint_resumes_without_network(tmp_path: Path) -> None:
    base = load_discovery_config(CONFIG)
    query = base.queries[2]
    config = replace(base, queries=(query,), query_by_id={query.query_id: query})

    def handler(_: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={
                "total_count": 1,
                "incomplete_results": False,
                "items": [_item("R1", "a")],
            },
        )

    checkpoints = _store(tmp_path, config)
    with GitHubCodeSearchClient(
        token=TOKEN,
        api_version=config.github_api_version,
        cache=ImmutableResponseCache(tmp_path / "cache" / "runs" / "unit-run"),
        retry_schedule_seconds=config.retry_schedule_seconds,
        transport=httpx.MockTransport(handler),
        sleep=lambda _: None,
        now=_Clock(),
    ) as client:
        first = GitHubDiscoveryOrchestrator(config, client, checkpoints).run()
    assert first.complete
    resumed = GitHubDiscoveryOrchestrator(config, None, checkpoints).run()
    assert resumed.config_sha256 == first.config_sha256
    assert resumed.diagnostics == first.diagnostics
    assert resumed.queries[0].memberships == first.queries[0].memberships
    assert resumed.queries[0].start_boundaries == first.queries[0].start_boundaries
    assert resumed.queries[0].end_boundaries == first.queries[0].end_boundaries
    assert resumed.queries[0].receipt_lineage == first.queries[0].receipt_lineage


def test_recovery_seals_interrupted_attempt_once_and_starts_fresh(tmp_path: Path) -> None:
    base = load_discovery_config(CONFIG)
    query = base.queries[0]
    config = replace(base, queries=(query,), query_by_id={query.query_id: query})
    store = _store(tmp_path, config)
    interrupted = store.begin_attempt(query)
    assert store.recover_interrupted() == (interrupted,)
    assert store.recover_interrupted() == ()
    terminal = json.loads((store.run_root / "attempts" / interrupted / "terminal.json").read_text())
    assert terminal["status"] == "INTERRUPTED"
    assert store.begin_attempt(query).endswith("0002")


def test_terminal_publication_interruption_is_recoverable(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    base = load_discovery_config(CONFIG)
    query = base.queries[0]
    config = replace(base, queries=(query,), query_by_id={query.query_id: query})
    store = _store(tmp_path, config)
    attempt_id = store.begin_attempt(query)
    failed = QueryRetrieval(
        query.query_id,
        (),
        (),
        (),
        compare_search_boundaries((), ()),
        (
            RetrievalFailure(
                RetrievalFailureKind.TRANSPORT,
                query.query_id,
                None,
                None,
                "simulated interruption",
            ),
        ),
    )
    original_link = os.link
    monkeypatch.setattr(os, "link", lambda *_: (_ for _ in ()).throw(OSError("crash")))
    with pytest.raises(OSError, match="crash"):
        store.finish_attempt(attempt_id, failed)
    assert not (store.root / attempt_id / "terminal.json").exists()
    monkeypatch.setattr(os, "link", original_link)
    assert store.recover_interrupted() == (attempt_id,)


def test_pre_request_and_staged_pair_recovery_are_inventoried_once(tmp_path: Path) -> None:
    base = load_discovery_config(CONFIG)
    query = base.queries[0]
    config = replace(base, queries=(query,), query_by_id={query.query_id: query})
    store = _store(tmp_path, config)
    attempt_id = store.begin_attempt(query)
    context = ReceiptContext(
        attempt_id,
        store.run_identity.identity_sha256,
        query.query_id,
        f"{query.query_id}:unpartitioned",
        "START_PROBE",
        1,
        0,
    )
    cache = ImmutableResponseCache(store.run_root)
    event_id = cache.begin_request(
        context=context,
        transport_attempt=0,
        method="GET",
        url="https://api.github.com/search/code",
        request_parameters={"q": query.query, "per_page": 100, "page": 1},
    )
    staged = store.run_root / "staging" / attempt_id / event_id / "pair"
    staged.mkdir(parents=True)
    (staged / "manifest.json").write_text("{}\n")
    (staged / "body").write_bytes(b"{}")
    assert store.recover_interrupted() == (attempt_id,)
    wal_terminal = json.loads(
        (store.run_root / "wal" / attempt_id / event_id / "terminal.json").read_text()
    )
    assert wal_terminal["status"] == "RECOVERED_INTERRUPTED"
    quarantine = store.run_root / "quarantine" / attempt_id / event_id / "pair"
    assert (quarantine / "manifest.json").is_file()
    assert store.recover_interrupted() == ()


def test_resume_identity_ignores_unrelated_commit_but_rejects_source_change(
    tmp_path: Path,
) -> None:
    base = load_discovery_config(CONFIG)
    query = base.queries[0]
    config = replace(base, queries=(query,), query_by_id={query.query_id: query})
    store = _store(tmp_path, config)
    store.record_invocation(
        code_commit="c" * 40,
        dependency_lock_sha256="b" * 64,
        api_version=config.github_api_version,
    )
    changed_rows = tuple(
        (path, "d" * 64 if index == 1 else digest)
        for index, (path, digest) in enumerate(store.run_identity.source_manifest)
    )
    encoded = (
        json.dumps(
            [{"path": path, "sha256": digest} for path, digest in changed_rows],
            sort_keys=True,
            separators=(",", ":"),
        ).encode()
        + b"\n"
    )
    changed = DiscoveryRunIdentity(
        store.run_identity.run_id,
        config.sha256,
        store.run_identity.ordered_query_ids,
        changed_rows,
        hashlib.sha256(encoded).hexdigest(),
    )
    with pytest.raises(RuntimeError, match="immutable cache collision"):
        DiscoveryCheckpointStore(store.run_root / "checkpoints", config.sha256, changed)


def test_invocation_commit_verifies_source_and_dependency_lock(tmp_path: Path) -> None:
    repository = tmp_path / "repository"
    repository.mkdir()
    (repository / "scientific.py").write_text("frozen\n")
    (repository / "uv.lock").write_text("lock\n")
    subprocess.run(["git", "init", "-q"], cwd=repository, check=True)
    subprocess.run(["git", "add", "."], cwd=repository, check=True)
    subprocess.run(
        [
            "git",
            "-c",
            "user.name=Test",
            "-c",
            "user.email=test@example.invalid",
            "commit",
            "-qm",
            "freeze",
        ],
        cwd=repository,
        check=True,
    )
    commit = subprocess.run(
        ["git", "rev-parse", "HEAD"],
        cwd=repository,
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()
    source_hash = hashlib.sha256((repository / "scientific.py").read_bytes()).hexdigest()
    lock_hash = hashlib.sha256((repository / "uv.lock").read_bytes()).hexdigest()
    identity = DiscoveryRunIdentity(
        "commit-bound",
        "a" * 64,
        ("q",),
        (("scientific.py", source_hash),),
        "c" * 64,
    )
    store = DiscoveryCheckpointStore(tmp_path / "run" / "checkpoints", "a" * 64, identity)
    store.record_invocation(
        code_commit=commit,
        dependency_lock_sha256=lock_hash,
        api_version="2026-03-10",
        repository_root=repository,
    )
    with pytest.raises(RuntimeError, match="dependency lock"):
        store.record_invocation(
            code_commit=commit,
            dependency_lock_sha256="b" * 64,
            api_version="2026-03-10",
            repository_root=repository,
        )


def test_final_manifest_refuses_new_attempt_receipt_and_checkpoint_writes(
    tmp_path: Path,
) -> None:
    base = load_discovery_config(CONFIG)
    query = base.queries[0]
    config = replace(base, queries=(query,), query_by_id={query.query_id: query})

    def handler(_: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={
                "total_count": 0,
                "incomplete_results": False,
                "items": [],
            },
        )

    store = _store(tmp_path, config)
    run_root = store.run_root
    with GitHubCodeSearchClient(
        token=TOKEN,
        api_version=config.github_api_version,
        cache=ImmutableResponseCache(run_root),
        retry_schedule_seconds=config.retry_schedule_seconds,
        transport=httpx.MockTransport(handler),
        sleep=lambda _: None,
        now=_Clock(),
    ) as client:
        result = GitHubDiscoveryOrchestrator(config, client, store).run()
    assert result.complete
    with pytest.raises(RuntimeError, match="finalized"):
        store.begin_attempt(query)
    with pytest.raises(RuntimeError, match="finalized"):
        store.finish_attempt("missing", result.queries[0])
    response = httpx.Response(
        200,
        request=httpx.Request("GET", "https://api.github.com/search/code"),
        json={"total_count": 0, "incomplete_results": False, "items": []},
    )
    with pytest.raises(RuntimeError, match="finalized"):
        ImmutableResponseCache(run_root).store(
            method="GET",
            url="https://api.github.com/search/code",
            request_parameters={"q": query.query, "per_page": 100, "page": 1},
            api_version=config.github_api_version,
            started_at=datetime(2026, 8, 13, tzinfo=UTC),
            completed_at=datetime(2026, 8, 13, tzinfo=UTC),
            response=response,
            context=ReceiptContext(
                "forbidden",
                store.run_identity.identity_sha256,
                query.query_id,
                f"{query.query_id}:unpartitioned",
                "START_PROBE",
                1,
                0,
            ),
        )


def test_incomplete_result_leaf_exhaustion_is_diagnostic_only(tmp_path: Path) -> None:
    base = load_discovery_config(CONFIG)
    query = base.queries[0]
    config = replace(
        base,
        queries=(query,),
        query_by_id={query.query_id: query},
        maximum_retries=1,
        retry_schedule_seconds=(0,),
    )

    def handler(_: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={"total_count": 0, "incomplete_results": True, "items": []},
        )

    store = _store(tmp_path, config)
    with GitHubCodeSearchClient(
        token=TOKEN,
        api_version=config.github_api_version,
        cache=ImmutableResponseCache(store.run_root),
        retry_schedule_seconds=config.retry_schedule_seconds,
        transport=httpx.MockTransport(handler),
        sleep=lambda _: None,
        now=_Clock(),
    ) as client:
        result = GitHubDiscoveryOrchestrator(config, client, store).run()
    assert not result.complete
    assert result.diagnostics.memberships == ()
    terminals = list((store.run_root / "attempts").glob("*/terminal.json"))
    assert json.loads(terminals[0].read_text())["status"] == "INCOMPLETE_DIAGNOSTIC"
    assert not (store.run_root / "run_manifest.json").exists()


@pytest.mark.parametrize("status", (429, 403, 500, 503))
def test_v4_transport_retries_have_explicit_nonfinal_roles(
    status: int, tmp_path: Path
) -> None:
    base = load_discovery_config(CONFIG)
    query = base.queries[0]
    config = replace(
        base,
        queries=(query,),
        query_by_id={query.query_id: query},
        maximum_retries=1,
        retry_schedule_seconds=(0,),
    )
    call = 0

    def handler(_: httpx.Request) -> httpx.Response:
        nonlocal call
        call += 1
        if call % 2:
            headers = {"X-RateLimit-Remaining": "0"} if status == 403 else {}
            return httpx.Response(status, headers=headers, json={"message": "retry"})
        return httpx.Response(
            200,
            json={"total_count": 0, "incomplete_results": False, "items": []},
        )

    store = _store(tmp_path, config)
    with GitHubCodeSearchClient(
        token=TOKEN,
        api_version=config.github_api_version,
        cache=ImmutableResponseCache(store.run_root),
        retry_schedule_seconds=config.retry_schedule_seconds,
        transport=httpx.MockTransport(handler),
        sleep=lambda _: None,
        now=_Clock(),
    ) as client:
        result = GitHubDiscoveryOrchestrator(config, client, store).run()
    assert result.complete
    roles = [
        json.loads(path.read_text())["role"]
        for path in sorted((store.run_root / "receipts").glob("*/manifest.json"))
    ]
    assert roles.count("TRANSPORT_RETRY") == 3
    assert set(roles) == {"TRANSPORT_RETRY", "START_PROBE", "START_LEAF", "END_LEAF"}


def test_v4_incomplete_results_have_explicit_semantic_rejected_roles(tmp_path: Path) -> None:
    base = load_discovery_config(CONFIG)
    query = base.queries[0]
    config = replace(
        base,
        queries=(query,),
        query_by_id={query.query_id: query},
        maximum_retries=1,
        retry_schedule_seconds=(0,),
    )
    call = 0

    def handler(_: httpx.Request) -> httpx.Response:
        nonlocal call
        call += 1
        return httpx.Response(
            200,
            json={
                "total_count": 0,
                "incomplete_results": bool(call % 2),
                "items": [],
            },
        )

    store = _store(tmp_path, config)
    with GitHubCodeSearchClient(
        token=TOKEN,
        api_version=config.github_api_version,
        cache=ImmutableResponseCache(store.run_root),
        retry_schedule_seconds=config.retry_schedule_seconds,
        transport=httpx.MockTransport(handler),
        sleep=lambda _: None,
        now=_Clock(),
    ) as client:
        result = GitHubDiscoveryOrchestrator(config, client, store).run()
    assert result.complete
    roles = [
        json.loads(path.read_text())["role"]
        for path in sorted((store.run_root / "receipts").glob("*/manifest.json"))
    ]
    assert roles.count("SEMANTIC_RETRY_REJECTED") == 3
    assert set(roles) == {
        "SEMANTIC_RETRY_REJECTED",
        "START_PROBE",
        "START_LEAF",
        "END_LEAF",
    }


def test_exhausted_rate_limit_appends_fresh_same_run_attempt(tmp_path: Path) -> None:
    base = load_discovery_config(CONFIG)
    query = base.queries[0]
    config = replace(
        base,
        queries=(query,),
        query_by_id={query.query_id: query},
        maximum_retries=0,
        retry_schedule_seconds=(),
    )
    store = _store(tmp_path, config)

    def blocked(_: httpx.Request) -> httpx.Response:
        return httpx.Response(
            403,
            headers={"X-RateLimit-Remaining": "0"},
            json={"message": "rate limit"},
        )

    with GitHubCodeSearchClient(
        token=TOKEN,
        api_version=config.github_api_version,
        cache=ImmutableResponseCache(store.run_root),
        retry_schedule_seconds=(),
        transport=httpx.MockTransport(blocked),
        sleep=lambda _: None,
        now=_Clock(),
    ) as client:
        first = GitHubDiscoveryOrchestrator(config, client, store).run()
    assert not first.complete

    def recovered(_: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={"total_count": 0, "incomplete_results": False, "items": []},
        )

    with GitHubCodeSearchClient(
        token=TOKEN,
        api_version=config.github_api_version,
        cache=ImmutableResponseCache(store.run_root),
        retry_schedule_seconds=(),
        transport=httpx.MockTransport(recovered),
        sleep=lambda _: None,
        now=_Clock(),
    ) as client:
        second = GitHubDiscoveryOrchestrator(config, client, store).run()
    assert second.complete
    statuses = [
        json.loads(path.read_text())["status"]
        for path in sorted((store.run_root / "attempts").glob("*/terminal.json"))
    ]
    assert statuses == ["INCOMPLETE_DIAGNOSTIC", "ACCEPTED"]


def test_nonretryable_failure_is_diagnostic_and_resume_can_finalize(tmp_path: Path) -> None:
    base = load_discovery_config(CONFIG)
    query = base.queries[0]
    config = replace(
        base,
        queries=(query,),
        query_by_id={query.query_id: query},
        maximum_retries=0,
        retry_schedule_seconds=(),
    )
    store = _store(tmp_path, config)

    def not_found(_: httpx.Request) -> httpx.Response:
        return httpx.Response(404, content=b"not-json")

    with GitHubCodeSearchClient(
        token=TOKEN,
        api_version=config.github_api_version,
        cache=ImmutableResponseCache(store.run_root),
        retry_schedule_seconds=(),
        transport=httpx.MockTransport(not_found),
        sleep=lambda _: None,
        now=_Clock(),
    ) as client:
        first = GitHubDiscoveryOrchestrator(config, client, store).run()
    assert not first.complete
    first_receipt = next((store.run_root / "receipts").glob("*/manifest.json"))
    assert json.loads(first_receipt.read_text())["role"] == (
        "TRANSPORT_FAILURE_DIAGNOSTIC"
    )

    def recovered(_: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={"total_count": 0, "incomplete_results": False, "items": []},
        )

    with GitHubCodeSearchClient(
        token=TOKEN,
        api_version=config.github_api_version,
        cache=ImmutableResponseCache(store.run_root),
        retry_schedule_seconds=(),
        transport=httpx.MockTransport(recovered),
        sleep=lambda _: None,
        now=_Clock(),
    ) as client:
        second = GitHubDiscoveryOrchestrator(config, client, store).run()
    assert second.complete
    roles_by_attempt = {
        json.loads(path.read_text())["attempt_id"]: json.loads(path.read_text())["role"]
        for path in sorted((store.run_root / "receipts").glob("*/manifest.json"))
    }
    assert list(roles_by_attempt.values()).count("TRANSPORT_FAILURE_DIAGNOSTIC") == 1
    assert all(
        role != "TRANSPORT_FAILURE_DIAGNOSTIC"
        for attempt, role in roles_by_attempt.items()
        if attempt.endswith("attempt-0002")
    )
