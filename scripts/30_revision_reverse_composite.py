"""Execute or strictly validate reverse-call fixed-point discovery."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path

import polars as pl

from sbomtrail.config import find_repository_root
from sbomtrail.revision.discovery import load_discovery_config
from sbomtrail.revision.discovery_run_diagnostics import (
    ValidatedDiscoveryRun,
    validate_discovery_run,
)
from sbomtrail.revision.reverse_composite import (
    PinnedRepository,
    acquire_github_callers,
    execute_reverse_fixed_point,
    github_external_ref_resolver_factory,
    run_github_dynamic_search,
    validate_fixed_point_composite,
)


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser()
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
    parser.add_argument("--execute", action="store_true")
    parser.add_argument("--evidence-root", type=Path)
    parser.add_argument("--composite-manifest", type=Path)
    parser.add_argument("--initial-repositories", type=Path)
    parser.add_argument("--ready-source-snapshot", type=Path)
    parser.add_argument("--invocation", type=Path)
    parser.add_argument(
        "--registry", type=Path, default=Path("configs/revision_v1/generator_registry.yaml")
    )
    parser.add_argument(
        "--methodology", type=Path, default=Path("configs/revision_v1/methodology.yaml")
    )
    parser.add_argument("--git-cache", type=Path, default=Path("data/cache/git/revision-v1"))
    parser.add_argument(
        "--output", type=Path, default=Path("data/processed/revision_v1/reverse-composite")
    )
    return parser.parse_args()


def _load_repositories(path: Path) -> tuple[PinnedRepository, ...]:
    payload = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(payload, dict) or set(payload) != {"schema_version", "repositories"}:
        raise SystemExit("initial repository inventory schema is invalid")
    rows = payload.get("repositories")
    if payload.get("schema_version") != 1 or not isinstance(rows, list):
        raise SystemExit("initial repository inventory schema is invalid")
    try:
        repositories = tuple(
            PinnedRepository(
                canonical_repository=str(item["canonical_repository"]),
                github_node_id=str(item["github_node_id"]),
                pinned_tip=str(item["pinned_tip"]),
                checkout=Path(str(item["checkout"])),
                snapshot_sha256=str(item["snapshot_sha256"]),
            )
            for item in rows
        )
    except (KeyError, TypeError, ValueError) as exception:
        raise SystemExit(f"initial repository inventory is invalid: {exception}") from exception
    if repositories != tuple(sorted(repositories)):
        raise SystemExit("initial repository inventory must be deterministically sorted")
    return repositories


def _ready_node_ids(path: Path) -> set[str]:
    if path.suffix == ".parquet":
        frame = pl.read_parquet(path)
        required = {"state", "github_node_id"}
        if not required.issubset(frame.columns):
            raise SystemExit("ready-source snapshot lacks state/github_node_id")
        return set(
            frame.filter(pl.col("state") == "ELIGIBLE")
            .select("github_node_id")
            .drop_nulls()
            .to_series()
            .to_list()
        )
    payload = json.loads(path.read_text(encoding="utf-8"))
    rows = payload.get("repositories") if isinstance(payload, dict) else None
    if not isinstance(rows, list):
        raise SystemExit("ready-source snapshot schema is unsupported")
    nodes = {
        str(item["github_node_id"])
        for item in rows
        if isinstance(item, dict) and item.get("github_node_id")
    }
    if len(nodes) != len(rows):
        raise SystemExit("ready-source snapshot contains an unresolved node identity")
    return nodes


def _static_invocation_path(cache_root: Path, run_id: str, static: ValidatedDiscoveryRun) -> Path:
    run_root = cache_root / "runs" / run_id
    invocation_rows = []
    for path in sorted((run_root / "invocations").glob("invocation-*.json")):
        row = json.loads(path.read_text(encoding="utf-8"))
        invocation_rows.append(
            (str(row.get("code_commit")), str(row.get("dependency_lock_sha256")))
        )
    unique = set(invocation_rows)
    if len(unique) != 1:
        raise SystemExit("static run does not have one coherent commit/lock invocation")
    code_commit, lock_sha256 = unique.pop()
    source_manifest = [
        {"path": path, "sha256": digest} for path, digest in static.identity.source_manifest
    ]
    payload = {
        "schema_version": 1,
        "authority_mode": "git_checkout",
        "code_commit": code_commit,
        "source_manifest": source_manifest,
        "source_tree_sha256": static.identity.source_tree_sha256,
        "dependency_lock_path": "uv.lock",
        "dependency_lock_sha256": lock_sha256,
    }
    encoded = (
        json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":")) + "\n"
    ).encode()
    path = cache_root / "composite-invocations" / f"{run_id}.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists() and path.read_bytes() != encoded:
        raise SystemExit("immutable composite invocation collision")
    if not path.exists():
        path.write_bytes(encoded)
    if hashlib.sha256(encoded).hexdigest() != hashlib.sha256(path.read_bytes()).hexdigest():
        raise SystemExit("composite invocation write verification failed")
    return path


def main() -> int:
    args = parse_args()
    config = load_discovery_config(args.config)
    static = validate_discovery_run(config=config, cache_root=args.cache, run_id=args.static_run_id)
    repository_root = find_repository_root()
    if args.execute:
        required = {
            "--initial-repositories": args.initial_repositories,
            "--ready-source-snapshot": args.ready_source_snapshot,
        }
        missing = [name for name, value in required.items() if value is None]
        if missing:
            raise SystemExit(f"--execute requires: {', '.join(missing)}")
        if args.evidence_root is not None or args.composite_manifest is not None:
            raise SystemExit("validation-only composite arguments cannot be used with --execute")
        token = os.environ.get("GITHUB_TOKEN")
        if not token:
            raise SystemExit("GITHUB_TOKEN is required only with --execute")
        assert args.initial_repositories is not None
        assert args.ready_source_snapshot is not None
        initial = _load_repositories(args.initial_repositories)
        invocation = args.invocation or _static_invocation_path(
            args.cache, args.static_run_id, static
        )
        required_initial_nodes = _ready_node_ids(args.ready_source_snapshot)
        required_initial_nodes.update(
            membership.repository_node_id
            for query in static.queries
            for membership in query.memberships
        )
        composite_path = execute_reverse_fixed_point(
            destination=args.output,
            static_run_manifest=args.cache / "runs" / args.static_run_id / "run_manifest.json",
            ready_source_snapshot=args.ready_source_snapshot,
            initial_repositories=initial,
            required_initial_node_ids=tuple(sorted(required_initial_nodes)),
            base_config=config,
            registry_path=args.registry,
            methodology_path=args.methodology,
            invocation_path=invocation,
            repository_root=repository_root,
            dynamic_runner=lambda dynamic, run_id, cache: run_github_dynamic_search(
                dynamic,
                run_id,
                cache,
                token=token,
                repository_root=repository_root,
            ),
            caller_acquirer=lambda candidates, iteration, work: acquire_github_callers(
                candidates,
                iteration,
                work,
                token=token,
                repository_root=repository_root,
                methodology_path=args.methodology,
                git_cache_root=args.git_cache,
            ),
            external_ref_resolver_factory=github_external_ref_resolver_factory(
                token=token,
                repository_root=repository_root,
                methodology_path=args.methodology,
                git_cache_root=args.git_cache,
            ),
        )
        print(
            json.dumps(
                {"status": "DISCOVERY_FIXED_POINT", "composite": str(composite_path)},
                indent=2,
                sort_keys=True,
            )
        )
        return 0
    if args.evidence_root is None or args.composite_manifest is None:
        raise SystemExit("validation mode requires --evidence-root and --composite-manifest")
    composite = validate_fixed_point_composite(
        composite_manifest=args.composite_manifest,
        evidence_root=args.evidence_root,
        static_run_manifest_sha256=static.run_manifest_sha256,
        base_config=config,
        repository_root=repository_root,
    )
    print(
        json.dumps(
            {
                "status": "DISCOVERY_FIXED_POINT",
                "composite_manifest_sha256": composite.manifest_sha256,
                "iteration_count": composite.iteration_count,
                "coordinate_count": len(composite.coordinates),
                "dynamic_query_count": len(composite.dynamic_queries),
            },
            indent=2,
            sort_keys=True,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
