"""Plan or explicitly execute revised partitioned GitHub candidate discovery."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import subprocess
from dataclasses import asdict
from pathlib import Path

from sbomtrail.config import find_repository_root
from sbomtrail.logging import configure_logging
from sbomtrail.revision.discovery import load_discovery_config
from sbomtrail.revision.github_discovery import (
    DiscoveryCheckpointStore,
    ExclusiveDiscoveryRunLock,
    GitHubCodeSearchClient,
    GitHubDiscoveryOrchestrator,
    ImmutableResponseCache,
    build_discovery_run_identity,
)


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--config",
        type=Path,
        default=Path("configs/revision_v1/discovery_queries.yaml"),
    )
    parser.add_argument("--run-id")
    parser.add_argument(
        "--cache",
        type=Path,
        default=Path("data/cache/github/revision-v1-discovery"),
    )
    parser.add_argument(
        "--execute",
        action="store_true",
        help="perform the scientific retrieval; omission produces a network-free dry run",
    )
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    configure_logging()
    config = load_discovery_config(args.config)
    if not args.execute:
        plan = GitHubDiscoveryOrchestrator(config, None).dry_run()
        print(json.dumps(asdict(plan), indent=2, sort_keys=True))
        return 0

    token = os.environ.get("GITHUB_TOKEN")
    if not token:
        raise SystemExit("GITHUB_TOKEN is required only with --execute")
    if not args.run_id:
        raise SystemExit("--run-id is required with --execute")
    repository_root = find_repository_root()
    run_root = args.cache / "runs" / args.run_id
    with ExclusiveDiscoveryRunLock(args.cache):
        identity = build_discovery_run_identity(
            repository_root=repository_root, config=config, run_id=args.run_id
        )
        cache = ImmutableResponseCache(run_root)
        checkpoints = DiscoveryCheckpointStore(run_root / "checkpoints", config.sha256, identity)
        if not checkpoints.finalized:
            checkpoints.recover_interrupted()
            commit = subprocess.run(
                ["git", "rev-parse", "HEAD"],
                cwd=repository_root,
                check=True,
                capture_output=True,
                text=True,
            ).stdout.strip()
            checkpoints.record_invocation(
                code_commit=commit,
                dependency_lock_sha256=hashlib.sha256(
                    (repository_root / "uv.lock").read_bytes()
                ).hexdigest(),
                api_version=config.github_api_version,
                repository_root=repository_root,
            )
        with GitHubCodeSearchClient(
            token=token,
            api_version=config.github_api_version,
            cache=cache,
            retry_schedule_seconds=config.retry_schedule_seconds,
        ) as client:
            result = GitHubDiscoveryOrchestrator(config, client, checkpoints).run()
    summary = {
        "complete": result.complete,
        "config_sha256": result.config_sha256,
        "failure_count": len(result.failures),
        "membership_count": len(result.diagnostics.memberships),
        "unique_repository_count": result.diagnostics.unique_repository_count,
    }
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0 if result.complete else 2


if __name__ == "__main__":
    raise SystemExit(main())
