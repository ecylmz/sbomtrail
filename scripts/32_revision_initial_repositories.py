"""Plan or execute the exact initial repository materialization for script 30."""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path

from sbomtrail.config import find_repository_root
from sbomtrail.revision.discovery import load_discovery_config
from sbomtrail.revision.initial_repositories import (
    DEFAULT_BATCH_SIZE,
    MINIMUM_FREE_BYTES,
    _source_bundle,
    materialize_initial_repositories,
    planned_batch_count,
    validate_and_plan,
    validate_minimum_free_bytes,
)
from sbomtrail.revision.repository_acquisition import validate_run_id


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description=(
            "Materialize the ready-plus-static repository union as full pinned worktrees. "
            "The default is a read-only plan; --execute enables API/Git acquisition."
        )
    )
    parser.add_argument(
        "--config",
        type=Path,
        default=Path("configs/revision_v1/discovery_queries.yaml"),
    )
    parser.add_argument(
        "--cache",
        type=Path,
        default=Path("data/cache/github/revision-v1-discovery"),
    )
    parser.add_argument("--static-run-id", required=True)
    parser.add_argument(
        "--ready-source-snapshot",
        type=Path,
        default=Path("data/processed/revision_v1/repositories/repository_snapshot.parquet"),
    )
    parser.add_argument("--run-id", required=True)
    parser.add_argument(
        "--work-root",
        type=Path,
        default=Path("data/cache/github/revision-v1-initial-repositories"),
    )
    parser.add_argument(
        "--git-cache",
        type=Path,
        default=Path("data/cache/git/revision-v1"),
    )
    parser.add_argument(
        "--methodology",
        type=Path,
        default=Path("configs/revision_v1/methodology.yaml"),
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=Path("data/processed/revision_v1/initial-repositories"),
    )
    parser.add_argument("--batch-size", type=int, default=DEFAULT_BATCH_SIZE)
    parser.add_argument(
        "--minimum-free-bytes",
        type=int,
        default=MINIMUM_FREE_BYTES,
        help=f"may be raised but not lowered below {MINIMUM_FREE_BYTES}",
    )
    parser.add_argument("--execute", action="store_true")
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    validate_run_id(args.run_id)
    repository_root = find_repository_root()
    frozen_config = (repository_root / "configs/revision_v1/discovery_queries.yaml").resolve()
    frozen_methodology = (repository_root / "configs/revision_v1/methodology.yaml").resolve()
    config_path = (
        args.config if args.config.is_absolute() else repository_root / args.config
    ).resolve()
    methodology_path = (
        args.methodology
        if args.methodology.is_absolute()
        else repository_root / args.methodology
    ).resolve()
    if config_path != frozen_config:
        raise SystemExit("--config must be the frozen repository config path")
    if methodology_path != frozen_methodology:
        raise SystemExit("--methodology must be the frozen repository config path")
    validate_minimum_free_bytes(args.minimum_free_bytes)
    config = load_discovery_config(config_path)
    static, plan = validate_and_plan(
        config=config,
        cache_root=args.cache,
        static_run_id=args.static_run_id,
        ready_source_snapshot=args.ready_source_snapshot,
    )
    chunks = planned_batch_count(len(plan.requests), args.batch_size)
    if not args.execute:
        print(
            json.dumps(
                {
                    "mode": "DRY_RUN",
                    "status": "PLAN_ONLY",
                    "static_run_id": args.static_run_id,
                    "static_run_manifest_sha256": static.run_manifest_sha256,
                    "ready_source_snapshot": str(args.ready_source_snapshot),
                    "ready_node_count": plan.ready_node_count,
                    "static_node_count": plan.static_node_count,
                    "required_union_node_count": len(plan.requests),
                    "batch_count": chunks,
                    "batch_size": args.batch_size,
                    "minimum_free_bytes": args.minimum_free_bytes,
                    "source_bundle": _source_bundle(repository_root),
                    "network_enabled": False,
                    "output_written": False,
                },
                indent=2,
                sort_keys=True,
            )
        )
        return 0
    token = os.environ.get("GITHUB_TOKEN")
    live_static_required = any(
        request.ready_canonical_repository is None for request in plan.requests
    )
    if live_static_required and not token:
        raise SystemExit("GITHUB_TOKEN is required only with --execute")
    inventory = materialize_initial_repositories(
        plan=plan,
        static_run=static,
        static_run_id=args.static_run_id,
        ready_source_snapshot=args.ready_source_snapshot,
        output_directory=args.output / args.run_id,
        work_root=args.work_root / args.run_id,
        token=token or "",
        repository_root=repository_root,
        methodology_path=methodology_path,
        git_cache_root=args.git_cache,
        batch_size=args.batch_size,
        minimum_free_bytes=args.minimum_free_bytes,
    )
    print(
        json.dumps(
            {
                "mode": "EXECUTE",
                "status": "INITIAL_REPOSITORIES_COMPLETE",
                "initial_repositories": str(inventory),
                "manifest": str(inventory.with_name("initial-repositories.manifest.json")),
            },
            indent=2,
            sort_keys=True,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
