from __future__ import annotations

import hashlib
import json
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path

import httpx

from sbomtrail.revision.discovery import load_discovery_config
from sbomtrail.revision.discovery_run_diagnostics import (
    inspect_discovery_cache,
    validate_discovery_run,
    write_discovery_run_diagnostics,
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


def _complete_run(tmp_path: Path) -> tuple[object, Path, str]:
    base = load_discovery_config(CONFIG)
    query = base.queries[0]
    config = replace(base, queries=(query,), query_by_id={query.query_id: query})
    cache_root = tmp_path / "cache"
    run_id = "run-2026-08-13"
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
        token="never-persist-this-token",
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


def _rewrite_checkpoint_and_manifest(
    cache_root: Path, run_id: str, mutate: object
) -> None:
    run_root = cache_root / "runs" / run_id
    manifest_path = run_root / "run_manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    query_id = manifest["ordered_query_ids"][0]
    checkpoint_path = run_root / "checkpoints" / f"{query_id}.json"
    checkpoint = json.loads(checkpoint_path.read_text(encoding="utf-8"))
    assert callable(mutate)
    mutate(checkpoint)
    checkpoint_path.write_text(
        json.dumps(checkpoint, sort_keys=True, separators=(",", ":")) + "\n",
        encoding="utf-8",
    )
    manifest["checkpoint_sha256"][query_id] = hashlib.sha256(
        checkpoint_path.read_bytes()
    ).hexdigest()
    manifest_path.write_text(
        json.dumps(manifest, sort_keys=True, separators=(",", ":")) + "\n",
        encoding="utf-8",
    )


def test_v3_run_replays_receipts_and_authorizes_outputs(tmp_path: Path) -> None:
    config, cache_root, run_id = _complete_run(tmp_path)
    validated = validate_discovery_run(
        config=config, cache_root=cache_root, run_id=run_id  # type: ignore[arg-type]
    )
    assert len(validated.queries) == 1
    assert [point.observed_repositories for point in validated.diagnostics.query_yield] == [1]
    diagnostics = inspect_discovery_cache(
        config=config, cache_root=cache_root, run_id=run_id  # type: ignore[arg-type]
    )
    assert diagnostics.complete
    assert diagnostics.scientific_summary["candidate_outputs_authorized"] is True
    assert "never-persist-this-token" not in json.dumps(diagnostics.scientific_summary)


def test_legacy_cache_is_diagnostic_only(tmp_path: Path) -> None:
    config = load_discovery_config(CONFIG)
    diagnostics = inspect_discovery_cache(config=config, cache_root=tmp_path / "missing")
    assert not diagnostics.complete
    assert diagnostics.scientific_summary["reason_codes"] == [
        "RECEIPT_PROVENANCE_UNVERIFIED"
    ]
    assert diagnostics.scientific_summary["candidate_outputs_authorized"] is False


def test_tampered_body_fails_closed(tmp_path: Path) -> None:
    config, cache_root, run_id = _complete_run(tmp_path)
    body = next((cache_root / "runs" / run_id / "raw").glob("*.body"))
    body.write_bytes(b"{}")
    diagnostics = inspect_discovery_cache(
        config=config, cache_root=cache_root, run_id=run_id  # type: ignore[arg-type]
    )
    assert not diagnostics.complete
    assert diagnostics.scientific_summary["reason_codes"] == [
        "RECEIPT_BODY_HASH_MISMATCH"
    ]


def test_unlinked_run_receipt_invalidates_coherent_session(tmp_path: Path) -> None:
    config, cache_root, run_id = _complete_run(tmp_path)
    run_root = cache_root / "runs" / run_id
    (run_root / "requests" / f"{'c' * 64}.json").write_text("{}\n", encoding="utf-8")
    (run_root / "raw" / f"{'c' * 64}.body").write_bytes(b"{}")
    diagnostics = inspect_discovery_cache(
        config=config, cache_root=cache_root, run_id=run_id  # type: ignore[arg-type]
    )
    assert diagnostics.scientific_summary["reason_codes"] == [
        "RUN_RECEIPT_INVENTORY_MISMATCH"
    ]


def test_recursive_partition_receipts_are_required_for_replay(tmp_path: Path) -> None:
    base = load_discovery_config(CONFIG)
    query = base.queries[0]
    config = replace(
        base,
        queries=(query,),
        query_by_id={query.query_id: query},
        per_page=1,
        result_cap=1,
        minimum_file_size=0,
        maximum_file_size=1,
    )
    cache_root = tmp_path / "cache"
    run_id = "partition-run"
    run_root = cache_root / "runs" / run_id
    identity = DiscoveryRunIdentity(run_id, config.sha256, "a" * 40, "b" * 64)

    def handler(request: httpx.Request) -> httpx.Response:
        search = request.url.params["q"]
        suffix = "b" if "size:1..1" in search else "a"
        total = 1 if "size:0..0" in search or "size:1..1" in search else 2
        return httpx.Response(
            200,
            json={
                "total_count": total,
                "incomplete_results": False,
                "items": [
                    {
                        "repository": {
                            "node_id": f"R{suffix}",
                            "full_name": f"owner/{suffix}",
                            "id": 1 if suffix == "a" else 2,
                        },
                        "path": f"{suffix}.yml",
                        "sha": suffix * 40,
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
    validate_discovery_run(config=config, cache_root=cache_root, run_id=run_id)

    manifest_path = run_root / "run_manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    checkpoint_path = next((run_root / "checkpoints").glob("*.json"))
    checkpoint = json.loads(checkpoint_path.read_text(encoding="utf-8"))
    parent_id = f"{query.query_id}:size-0-1"
    removed = [
        row for row in checkpoint["receipt_lineage"] if row["partition_id"] == parent_id
    ]
    checkpoint["receipt_lineage"] = [
        row for row in checkpoint["receipt_lineage"] if row["partition_id"] != parent_id
    ]
    for row in removed:
        (run_root / "requests" / f"{row['record_id']}.json").unlink()
        (run_root / "raw" / f"{row['record_id']}.body").unlink()
    checkpoint_path.write_text(
        json.dumps(checkpoint, sort_keys=True, separators=(",", ":")) + "\n",
        encoding="utf-8",
    )
    manifest["checkpoint_sha256"][query.query_id] = hashlib.sha256(
        checkpoint_path.read_bytes()
    ).hexdigest()
    manifest_path.write_text(
        json.dumps(manifest, sort_keys=True, separators=(",", ":")) + "\n",
        encoding="utf-8",
    )
    diagnostics = inspect_discovery_cache(
        config=config, cache_root=cache_root, run_id=run_id
    )
    assert diagnostics.scientific_summary["reason_codes"] == [
        "PARTITION_BISECTION_RECEIPT_MISSING"
    ]


def test_tampered_selected_role_is_rejected_after_hash_rebinding(tmp_path: Path) -> None:
    config, cache_root, run_id = _complete_run(tmp_path)

    def mutate(checkpoint: dict[str, object]) -> None:
        lineage = checkpoint["receipt_lineage"]
        assert isinstance(lineage, list) and isinstance(lineage[0], dict)
        lineage[0]["role"] = "END_SELECTED"

    _rewrite_checkpoint_and_manifest(cache_root, run_id, mutate)
    diagnostics = inspect_discovery_cache(
        config=config, cache_root=cache_root, run_id=run_id  # type: ignore[arg-type]
    )
    assert diagnostics.scientific_summary["reason_codes"] == [
        "RECEIPT_SELECTED_ROLE_INVALID"
    ]


def test_symlinked_checkpoint_is_rejected(tmp_path: Path) -> None:
    config, cache_root, run_id = _complete_run(tmp_path)
    checkpoint = next((cache_root / "runs" / run_id / "checkpoints").glob("*.json"))
    target = tmp_path / "checkpoint-copy.json"
    checkpoint.replace(target)
    checkpoint.symlink_to(target)
    diagnostics = inspect_discovery_cache(
        config=config, cache_root=cache_root, run_id=run_id  # type: ignore[arg-type]
    )
    assert diagnostics.scientific_summary["reason_codes"] == [
        "RUN_DIRECTORY_ENTRY_INVALID"
    ]


def test_written_diagnostics_never_claim_candidate_materialization(tmp_path: Path) -> None:
    config, cache_root, run_id = _complete_run(tmp_path)
    diagnostics = inspect_discovery_cache(
        config=config, cache_root=cache_root, run_id=run_id  # type: ignore[arg-type]
    )
    destination = tmp_path / "diagnostics"
    hashes = write_discovery_run_diagnostics(
        destination=destination, diagnostics=diagnostics, code_commit="d" * 40
    )
    assert set(hashes) == {
        "diagnostic_manifest.json",
        "discovery_diagnostic_summary.json",
        "discovery_runtime_attempts.json",
    }
    manifest = json.loads((destination / "diagnostic_manifest.json").read_text())
    assert manifest["candidate_outputs_written"] is False
