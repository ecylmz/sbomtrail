from __future__ import annotations

import json
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path

import httpx
import polars as pl
import pytest

from sbomtrail.revision.discovery import DiscoveryConfig, load_discovery_config
from sbomtrail.revision.discovery_outputs import (
    IncompleteDiscoveryError,
    write_discovery_outputs,
)
from sbomtrail.revision.github_discovery import (
    DiscoveryCheckpointStore,
    DiscoveryRunIdentity,
    GitHubCodeSearchClient,
    GitHubDiscoveryOrchestrator,
    ImmutableResponseCache,
)

CONFIG = Path("configs/revision_v1/discovery_queries.yaml")


class _Clock:
    def __init__(self) -> None:
        self.value = datetime(2026, 8, 13, tzinfo=UTC)

    def __call__(self) -> datetime:
        self.value += timedelta(microseconds=1)
        return self.value


def _run(tmp_path: Path) -> tuple[DiscoveryConfig, Path, str]:
    base = load_discovery_config(CONFIG)
    queries = base.queries[:2]
    config = replace(
        base,
        queries=queries,
        query_by_id={query.query_id: query for query in queries},
    )
    cache_root = tmp_path / "cache"
    run_id = "output-run"
    run_root = cache_root / "runs" / run_id
    identity = DiscoveryRunIdentity(run_id, config.sha256, "a" * 40, "b" * 64)

    def handler(_: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={
                "total_count": 1,
                "incomplete_results": False,
                "items": [
                    {
                        "repository": {
                            "node_id": "R1",
                            "full_name": "owner/repo",
                            "id": 1,
                        },
                        "path": ".github/workflows/sbom.yml",
                        "sha": "c" * 40,
                    }
                ],
            },
        )

    store = DiscoveryCheckpointStore(run_root / "checkpoints", config.sha256, identity)
    with GitHubCodeSearchClient(
        token="test-token",
        api_version=config.github_api_version,
        cache=ImmutableResponseCache(run_root),
        retry_schedule_seconds=config.retry_schedule_seconds,
        transport=httpx.MockTransport(handler),
        sleep=lambda _: None,
        now=_Clock(),
    ) as client:
        result = GitHubDiscoveryOrchestrator(config, client, store).run()
        assert result.complete, result.failures
    return config, cache_root, run_id


def test_output_writer_revalidates_receipts_and_writes_stable_provenance(
    tmp_path: Path,
) -> None:
    config, cache_root, run_id = _run(tmp_path)
    destination = tmp_path / "output"
    hashes = write_discovery_outputs(
        destination=destination,
        config=config,
        cache_root=cache_root,
        run_id=run_id,
    )
    assert set(hashes) == {
        "discovery_overlap.parquet",
        "discovery_yield.parquet",
        "manifest.json",
        "query_completeness.parquet",
        "recall_membership.parquet",
    }
    manifest = json.loads((destination / "manifest.json").read_text())
    assert manifest["run_id"] == run_id
    assert manifest["run_manifest_sha256"]
    assert manifest["source_tree_sha256"] == "b" * 64
    yields = pl.read_parquet(destination / "discovery_yield.parquet")
    assert yields.filter(pl.col("level") == "query").height == 2
    assert yields["observed_repositories"].to_list() == [1] * yields.height


def test_output_gate_fails_before_materialization_on_tampered_receipt(
    tmp_path: Path,
) -> None:
    config, cache_root, run_id = _run(tmp_path)
    body = next((cache_root / "runs" / run_id / "raw").glob("*.body"))
    body.write_bytes(b"{}")
    destination = tmp_path / "output"
    with pytest.raises(IncompleteDiscoveryError, match="RECEIPT_BODY_HASH_MISMATCH"):
        write_discovery_outputs(
            destination=destination,
            config=config,
            cache_root=cache_root,
            run_id=run_id,
        )
    assert not destination.exists()
