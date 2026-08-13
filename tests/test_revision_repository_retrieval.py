from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx
import polars as pl

from sbomtrail.revision.github_discovery import ImmutableResponseCache
from sbomtrail.revision.repository_retrieval import (
    GitHubRepositorySnapshotClient,
    RepositorySnapshotCheckpointStore,
    RepositorySourceMembership,
    retrieve_repository_snapshots,
    write_repository_snapshot_output,
)


class _Clock:
    def __init__(self) -> None:
        self.value = datetime(2026, 8, 13, tzinfo=UTC)

    def __call__(self) -> datetime:
        self.value += timedelta(microseconds=1)
        return self.value


def _response(name: str = "NewOwner/Repo", *, fork: bool = False) -> dict[str, Any]:
    return {
        "data": {
            "repository": {
                "nameWithOwner": name,
                "id": "R_NODE",
                "databaseId": 42,
                "url": f"https://github.com/{name}",
                "isFork": fork,
                "isArchived": False,
                "isDisabled": False,
                "visibility": "PUBLIC",
                "defaultBranchRef": {"name": "main", "target": {"oid": "a" * 40}},
            }
        }
    }


def test_graphql_snapshot_preserves_redirect_and_tip_without_token(tmp_path: Path) -> None:
    requests: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        return httpx.Response(200, json=_response())

    with GitHubRepositorySnapshotClient(
        token="secret-token",
        api_version="2026-03-10",
        cache=ImmutableResponseCache(tmp_path / "cache"),
        transport=httpx.MockTransport(handler),
        sleep=lambda _: None,
        now=_Clock(),
    ) as client:
        row = client.retrieve("OldOwner/Repo")
    assert row.canonical_repository == "newowner/repo"
    assert row.redirect_alias_status == "redirect_or_transfer"
    assert row.github_node_id == "R_NODE"
    assert row.pinned_default_tip_sha == "a" * 40
    stored = b"".join(path.read_bytes() for path in tmp_path.rglob("*.*") if path.is_file())
    assert b"secret-token" not in stored
    assert json.loads(requests[0].content)["variables"] == {"owner": "oldowner", "name": "repo"}


def test_unavailable_repository_is_indeterminate_and_checkpointed(tmp_path: Path) -> None:
    calls = 0

    def handler(_: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        return httpx.Response(
            200,
            json={"data": {"repository": None}, "errors": [{"type": "NOT_FOUND"}]},
        )

    checkpoints = RepositorySnapshotCheckpointStore(tmp_path / "points", "c" * 64)
    with GitHubRepositorySnapshotClient(
        token="test",
        api_version="2026-03-10",
        cache=ImmutableResponseCache(tmp_path / "cache"),
        transport=httpx.MockTransport(handler),
        sleep=lambda _: None,
        now=_Clock(),
    ) as client:
        first = retrieve_repository_snapshots(["owner/repo", "OWNER/REPO"], client, checkpoints)
        second = retrieve_repository_snapshots(["owner/repo"], client, checkpoints)
    assert calls == 1
    assert first == second
    assert first[0].state == "INDETERMINATE"
    assert first[0].reason_code == "GRAPHQL_REPOSITORY_ERROR"


def test_snapshot_output_is_sorted_and_manifested(tmp_path: Path) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        variables = json.loads(request.content)["variables"]
        return httpx.Response(200, json=_response(f"{variables['owner']}/{variables['name']}"))

    checkpoints = RepositorySnapshotCheckpointStore(tmp_path / "points", "c" * 64)
    with GitHubRepositorySnapshotClient(
        token="test",
        api_version="2026-03-10",
        cache=ImmutableResponseCache(tmp_path / "cache"),
        transport=httpx.MockTransport(handler),
        sleep=lambda _: None,
        now=_Clock(),
    ) as client:
        rows = retrieve_repository_snapshots(["z/r", "a/r"], client, checkpoints)
    hashes = write_repository_snapshot_output(
        rows,
        tmp_path / "output",
        contract_sha256="c" * 64,
        code_commit="d" * 40,
        source_memberships=(
            RepositorySourceMembership("source", "record", "a/r", "a/r"),
        ),
    )
    assert set(hashes) == {
        "repository_snapshot.parquet",
        "repository_source_membership.parquet",
        "manifest.json",
    }
    frame = pl.read_parquet(tmp_path / "output/repository_snapshot.parquet")
    assert frame["normalized_requested_identity"].to_list() == ["a/r", "z/r"]
    manifest = json.loads((tmp_path / "output/manifest.json").read_text())
    assert manifest["state_counts"] == {"ELIGIBLE": 2}
    assert manifest["source_membership_count"] == 1
