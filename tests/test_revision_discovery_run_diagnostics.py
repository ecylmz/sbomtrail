from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest
import yaml

from sbomtrail.revision.discovery import (
    RecallMembership,
    SearchBoundarySnapshot,
    compare_search_boundaries,
    load_discovery_config,
)
from sbomtrail.revision.discovery_run_diagnostics import (
    inspect_discovery_cache,
    write_discovery_run_diagnostics,
)
from sbomtrail.revision.github_discovery import DiscoveryCheckpointStore, QueryRetrieval

ROOT = Path(__file__).resolve().parents[1]


def _config(tmp_path: Path) -> Path:
    path = tmp_path / "queries.yaml"
    payload = {
        "schema_version": 1,
        "manifest_version": "synthetic-v1",
        "endpoint": "/search/code",
        "github_api_version": "2026-03-10",
        "per_page": 100,
        "maximum_addressable_results_per_query": 1000,
        "global_unique_repository_limit": "none",
        "partition_algorithm": {
            "initial_file_size_range_bytes": [0, 100],
            "maximum_retries": 2,
            "retry_schedule_seconds": [1, 2],
        },
        "queries": [
            {"id": "q_alpha", "channel": "workflow", "query": '"alpha" path:x'},
            {"id": "q_beta", "channel": "script", "query": '"beta" path:y'},
        ],
    }
    path.write_text(yaml.safe_dump(payload, sort_keys=False), encoding="utf-8")
    return path


def _checkpoint(store: DiscoveryCheckpointStore, query_id: str, channel: str) -> None:
    partition_id = f"{query_id}:unpartitioned"
    blob_key = (f"node-{query_id}", "path/file", "blob-sha")
    boundary = SearchBoundarySnapshot(partition_id, 1, (blob_key,))
    drift = compare_search_boundaries((boundary,), (boundary,))
    store.save(
        QueryRetrieval(
            query_id=query_id,
            memberships=(
                RecallMembership(
                    query_id=query_id,
                    channel=channel,
                    partition_id=partition_id,
                    repository_node_id=blob_key[0],
                    path=blob_key[1],
                    blob_sha=blob_key[2],
                ),
            ),
            start_boundaries=(boundary,),
            end_boundaries=(boundary,),
            drift=drift,
            failures=(),
        )
    )


def _request(
    cache: Path,
    *,
    record_id: str,
    query: str,
    status: int,
    started_at: str,
    total_count: int,
    incomplete_results: bool,
) -> None:
    body = json.dumps(
        {"total_count": total_count, "incomplete_results": incomplete_results, "items": []},
        sort_keys=True,
    ).encode()
    (cache / "raw").mkdir(parents=True, exist_ok=True)
    (cache / "requests").mkdir(parents=True, exist_ok=True)
    (cache / "raw" / f"{record_id}.body").write_bytes(body)
    manifest = {
        "schema_version": 2,
        "record_id": record_id,
        "method": "GET",
        "url": "https://api.github.com/search/code",
        "request_parameters": {"q": query, "page": 1, "per_page": 100},
        "request_headers": {
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2026-03-10",
        },
        "started_at": started_at,
        "completed_at": started_at,
        "status_code": status,
        "body_sha256": hashlib.sha256(body).hexdigest(),
        "response": {
            "retry_after": "1" if status == 429 else None,
            "rate_limit_remaining": "0" if status == 429 else "9",
        },
    }
    (cache / "requests" / f"{record_id}.json").write_text(
        json.dumps(manifest, sort_keys=True), encoding="utf-8"
    )


def test_complete_cache_preserves_duplicate_attempt_diagnostics_and_replays(tmp_path: Path) -> None:
    config = load_discovery_config(_config(tmp_path))
    cache = tmp_path / "cache"
    store = DiscoveryCheckpointStore(cache / "checkpoints", config.sha256)
    _checkpoint(store, "q_alpha", "workflow")
    _checkpoint(store, "q_beta", "script")
    query = '"alpha" path:x size:0..100'
    _request(
        cache,
        record_id="a" * 64,
        query=query,
        status=429,
        started_at="2026-08-13T10:00:00+00:00",
        total_count=1001,
        incomplete_results=True,
    )
    _request(
        cache,
        record_id="b" * 64,
        query=query,
        status=200,
        started_at="2026-08-13T10:00:01+00:00",
        total_count=1,
        incomplete_results=False,
    )
    diagnostics = inspect_discovery_cache(config=config, cache_root=cache)
    summary = diagnostics.scientific_summary
    assert summary["status"] == "COMPLETE"
    assert summary["valid_checkpoint_count"] == 2
    assert summary["incomplete_query_families"] == []
    raw = summary["raw_request_diagnostics"]
    assert raw["manifest_file_count"] == 2
    assert raw["logical_request_count"] == 1
    assert raw["duplicate_attempt_count"] == 1
    assert raw["retry_signal_count"] == 1
    assert raw["incomplete_results_true_count"] == 1
    assert raw["over_result_cap_response_count"] == 1
    runtime = diagnostics.runtime_detail["attempts"]
    assert sorted(row["attempt_ordinal"] for row in runtime) == [1, 2]
    assert all("request_parameters" not in row for row in runtime)

    first = write_discovery_run_diagnostics(
        destination=tmp_path / "out-a", diagnostics=diagnostics, code_commit="8124d3c"
    )
    replay = inspect_discovery_cache(config=config, cache_root=cache)
    second = write_discovery_run_diagnostics(
        destination=tmp_path / "out-b", diagnostics=replay, code_commit="8124d3c"
    )
    assert first == second
    assert (tmp_path / "out-a/discovery_diagnostic_summary.json").read_bytes() == (
        tmp_path / "out-b/discovery_diagnostic_summary.json"
    ).read_bytes()


def test_partial_cache_is_explicitly_incomplete_and_writes_no_candidate_outputs(
    tmp_path: Path,
) -> None:
    config = load_discovery_config(_config(tmp_path))
    cache = tmp_path / "cache"
    store = DiscoveryCheckpointStore(cache / "checkpoints", config.sha256)
    _checkpoint(store, "q_alpha", "workflow")
    diagnostics = inspect_discovery_cache(config=config, cache_root=cache)
    summary = diagnostics.scientific_summary
    assert summary["status"] == "DISCOVERY_INCOMPLETE"
    assert summary["reason_codes"] == ["MISSING_CHECKPOINTS"]
    assert summary["missing_query_ids"] == ["q_beta"]
    assert summary["candidate_outputs_authorized"] is False
    assert summary["candidate_union_materialized"] is False
    assert summary["saturation_outputs_materialized"] is False
    assert summary["incomplete_query_families"] == [
        {
            "channel": "script",
            "incomplete_query_ids": ["q_beta"],
            "incomplete_query_count": 1,
        }
    ]
    destination = tmp_path / "diagnostics"
    write_discovery_run_diagnostics(
        destination=destination, diagnostics=diagnostics, code_commit="8124d3c"
    )
    assert not any(
        "membership" in path.name or "yield" in path.name for path in destination.iterdir()
    )


@pytest.mark.parametrize(
    ("field", "value", "reason"),
    [
        ("schema_version", 99, "CHECKPOINT_INVALID_SCHEMA"),
        ("config_sha256", "0" * 64, "CHECKPOINT_CONFIG_HASH_MISMATCH"),
    ],
)
def test_tampered_checkpoint_is_invalid(
    tmp_path: Path, field: str, value: object, reason: str
) -> None:
    config = load_discovery_config(_config(tmp_path))
    cache = tmp_path / "cache"
    store = DiscoveryCheckpointStore(cache / "checkpoints", config.sha256)
    _checkpoint(store, "q_alpha", "workflow")
    checkpoint = cache / "checkpoints/q_alpha.json"
    payload = json.loads(checkpoint.read_text(encoding="utf-8"))
    payload[field] = value
    checkpoint.write_text(json.dumps(payload, sort_keys=True), encoding="utf-8")
    diagnostics = inspect_discovery_cache(config=config, cache_root=cache)
    invalid = diagnostics.scientific_summary["invalid_checkpoints"]
    assert {"query_id": "q_alpha", "reason_code": reason} in invalid
    assert diagnostics.scientific_summary["status"] == "DISCOVERY_INCOMPLETE"


def test_frozen_config_inventory_contains_all_62_expected_query_ids(tmp_path: Path) -> None:
    config = load_discovery_config(ROOT / "configs/revision_v1/discovery_queries.yaml")
    diagnostics = inspect_discovery_cache(config=config, cache_root=tmp_path / "empty")
    summary = diagnostics.scientific_summary
    assert summary["expected_query_count"] == 62
    assert summary["expected_query_ids"] == [query.query_id for query in config.queries]
    assert len(summary["missing_query_ids"]) == 62
    serialized = json.dumps(summary, sort_keys=True).lower()
    assert "started_at" not in serialized
    assert "completed_at" not in serialized
    assert "repository_full_name" not in serialized
