from __future__ import annotations

import json
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx
import pytest

from sbomtrail.revision.discovery import load_discovery_config
from sbomtrail.revision.github_discovery import (
    DiscoveryCheckpointStore,
    ExclusiveDiscoveryRunLock,
    GitHubCodeSearchClient,
    GitHubDiscoveryOrchestrator,
    ImmutableResponseCache,
)

CONFIG = Path("configs/revision_v1/discovery_queries.yaml")
TOKEN = "test-token-must-never-be-persisted"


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


def test_orchestrator_recurses_paginates_preserves_memberships_and_replays_drift(
    tmp_path: Path,
) -> None:
    base = load_discovery_config(CONFIG)
    query = base.queries[0]
    config = replace(
        base,
        per_page=1,
        result_cap=2,
        minimum_file_size=0,
        maximum_file_size=3,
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
        if "size:0..3" in search:
            payload = {"total_count": 3, "incomplete_results": False, "items": []}
        elif "size:0..1" in search:
            payload = {
                "total_count": 2,
                "incomplete_results": False,
                "items": [_item("R1", "a")] if page == 1 else [_item("R2", "b")],
            }
        elif "size:2..3" in search:
            payload = {
                "total_count": 1,
                "incomplete_results": False,
                "items": [_item("R1", "c")],
            }
        else:
            payload = {"total_count": 3, "incomplete_results": False, "items": []}
        return httpx.Response(200, headers={"ETag": '"stable"'}, json=payload)

    with GitHubCodeSearchClient(
        token=TOKEN,
        api_version=config.github_api_version,
        cache=ImmutableResponseCache(tmp_path),
        retry_schedule_seconds=config.retry_schedule_seconds,
        transport=httpx.MockTransport(handler),
        sleep=lambda _: None,
        now=_Clock(),
    ) as client:
        result = GitHubDiscoveryOrchestrator(config, client).run()

    assert result.complete
    assert result.diagnostics.unique_repository_count == 2
    assert len(result.diagnostics.memberships) == 3
    assert {row.partition_id for row in result.diagnostics.memberships} == {
        f"{query.query_id}:size-0-1",
        f"{query.query_id}:size-2-3",
    }
    assert sum("size:0..1" in search for search, _ in calls) == 4
    assert sum("size:2..3" in search for search, _ in calls) == 2
    assert sum(page == 2 for _, page in calls) == 2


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
        item = _item("R1", "a" if call_count == 1 else "b")
        return httpx.Response(
            200,
            json={"total_count": 1, "incomplete_results": False, "items": [item]},
        )

    with GitHubCodeSearchClient(
        token=TOKEN,
        api_version=config.github_api_version,
        cache=ImmutableResponseCache(tmp_path),
        retry_schedule_seconds=config.retry_schedule_seconds,
        transport=httpx.MockTransport(handler),
        sleep=lambda _: None,
        now=_Clock(),
    ) as client:
        result = GitHubDiscoveryOrchestrator(config, client).run()

    assert not result.complete
    assert result.queries[0].drift.classification == "SOURCE_DRIFT_INCOMPLETE"
    assert [failure.kind for failure in result.failures] == ["SOURCE_DRIFT"]


def test_orchestrator_rejects_total_count_change_during_pagination(tmp_path: Path) -> None:
    base = load_discovery_config(CONFIG)
    query = base.queries[0]
    config = replace(
        base,
        per_page=1,
        queries=(query,),
        query_by_id={query.query_id: query},
        retry_schedule_seconds=(0,),
        maximum_retries=1,
    )

    def handler(request: httpx.Request) -> httpx.Response:
        page = int(request.url.params["page"])
        total = 2 if page == 1 else 3
        return httpx.Response(
            200,
            json={
                "total_count": total,
                "incomplete_results": False,
                "items": [_item(f"R{page}", "a" if page == 1 else "b")],
            },
        )

    with GitHubCodeSearchClient(
        token=TOKEN,
        api_version=config.github_api_version,
        cache=ImmutableResponseCache(tmp_path),
        retry_schedule_seconds=config.retry_schedule_seconds,
        transport=httpx.MockTransport(handler),
        sleep=lambda _: None,
        now=_Clock(),
    ) as client:
        result = GitHubDiscoveryOrchestrator(config, client).run()

    assert not result.complete
    assert result.failures[0].kind == "SOURCE_DRIFT"
    assert result.failures[0].message == "total_count changed during pagination"


def test_complete_query_checkpoint_resumes_without_network(tmp_path: Path) -> None:
    base = load_discovery_config(CONFIG)
    query = base.queries[1]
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

    checkpoints = DiscoveryCheckpointStore(tmp_path / "checkpoints", config.sha256)
    with GitHubCodeSearchClient(
        token=TOKEN,
        api_version=config.github_api_version,
        cache=ImmutableResponseCache(tmp_path / "responses"),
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
    assert resumed.queries[0].receipt_lineage == ()
