#!/usr/bin/env python3
"""Bounded-versus-complete lock-path discrepancy analysis (AMENDMENT-017, ARD-051).

Subcommands: plan (read-only), parity (gate only), acquire (public blob:none clones
into a new cache), run (parity gate, then the population run and all outputs).

Outputs go only to data/processed/revision_v1/lock_discrepancy/ and clones only to
data/cache/git/lock-discrepancy/. No advisory, remediation, treatment, matching, or
AVDDB data is read.
"""

from __future__ import annotations

import argparse
import json
import logging
import platform
import subprocess
import sys
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict
from pathlib import Path

import polars as pl
import pyarrow as pa

from sbomtrail.config import find_repository_root
from sbomtrail.io import sha256_file
from sbomtrail.logging import configure_logging
from sbomtrail.revision import lock_discrepancy as ld

LOGGER = logging.getLogger("lock_discrepancy")

AUDIT = Path("data/interim/phase2_candidate_repository_audit.parquet")
FRAMEWORK = Path("data/processed/red_branch_candidate_framework.parquet")
ATTRITION = Path("data/processed/publication_attrition.parquet")
FROZEN_REPLAY = Path("data/processed/revision_v1_human_benchmark_replay.parquet")
FORENSIC_EVIDENCE = Path("validation/lock-path-forensic-recheck/evidence")
REVISION_SNAPSHOT = Path("data/processed/revision_v1/repositories/repository_snapshot.parquet")
REVISION_CACHE = Path("data/cache/git/revision-v1")
CLONE_ROOT = Path("data/cache/git/lock-discrepancy")
OUTPUT_ROOT = Path("data/processed/revision_v1/lock_discrepancy")

PAIRS_FILE = "lock_discrepancy_pairs.parquet"
SUMMARY_FILE = "lock_discrepancy_summary.csv"
MECHANISM_FILE = "lock_discrepancy_mechanisms.csv"
ACQUISITION_FILE = "lock_discrepancy_acquisition.parquet"
SCHEMA_FILE = "lock_discrepancy_schema.json"
PARITY_FILE = "parity.json"
MANIFEST_FILE = "manifest.json"

CODE_FILES = (
    "src/sbomtrail/revision/lock_discrepancy.py",
    "scripts/35_revision_lock_discrepancy.py",
    "src/sbomtrail/revision/local_git.py",
    "src/sbomtrail/revision/dependency_history.py",
    "src/sbomtrail/revision/human_benchmark_replay.py",
    "src/sbomtrail/revision/temporal.py",
    "src/sbomtrail/stats.py",
)


def _resolve(root: Path, value: Path, *, must_be_under: Path) -> Path:
    path = (value if value.is_absolute() else root / value).resolve()
    allowed = (root / must_be_under).resolve()
    if path != allowed and allowed not in path.parents:
        raise SystemExit(f"refusing path outside {must_be_under}: {path}")
    return path


def _git(root: Path, *arguments: str) -> str:
    completed = subprocess.run(
        ["git", "-C", str(root), *arguments], capture_output=True, text=True, check=False
    )
    return completed.stdout.strip()


def _load_inputs(root: Path, clone_root: Path) -> tuple[tuple[ld.SignalPair, ...], ld.MirrorIndex]:
    pairs = ld.load_signal_pairs(root / AUDIT)
    index = ld.build_mirror_index(
        root,
        forensic_evidence_directory=root / FORENSIC_EVIDENCE,
        revision_snapshot=root / REVISION_SNAPSHOT,
        revision_cache_root=root / REVISION_CACHE,
        clone_root=clone_root,
    )
    return pairs, index


def _clone_targets(pairs: tuple[ld.SignalPair, ...], index: ld.MirrorIndex) -> list[str]:
    repositories = sorted({pair.repository for pair in pairs if pair.ecosystem != "Maven"})
    return [repo for repo in repositories if index.lookup(repo) is None]


def _write_parity(output: Path, result: ld.ParityResult) -> str:
    return ld.write_json(result.payload(), output / PARITY_FILE)


def command_plan(root: Path, clone_root: Path) -> int:
    pairs, index = _load_inputs(root, clone_root)
    targets = _clone_targets(pairs, index)
    pending = [t for t in targets if index.failure(t) is None]
    print(
        json.dumps(
            {
                "pairs": len(pairs),
                "pairs_by_ecosystem": dict(Counter(p.ecosystem for p in pairs)),
                "repositories": len({p.repository for p in pairs}),
                "forensic_mirrors": sum(
                    1 for h in index.mirrors.values() if h.source is ld.MirrorSource.FORENSIC_MIRROR
                ),
                "revision_v1_mirrors": sum(
                    1
                    for h in index.mirrors.values()
                    if h.source is ld.MirrorSource.REVISION_V1_MIRROR
                ),
                "clone_targets": len(targets),
                "clone_targets_without_terminal_failure": len(pending),
            },
            indent=2,
            sort_keys=True,
        )
    )
    return 0


def command_parity(root: Path, clone_root: Path, output: Path) -> int:
    pairs, index = _load_inputs(root, clone_root)
    result = ld.run_parity_gate(pairs, index, root / FROZEN_REPLAY)
    digest = _write_parity(output, result)
    print(
        json.dumps(
            {
                "status": result.status,
                "compared_rows": result.compared_rows,
                "exact_rows": result.exact_rows,
                "parity_sha256": digest,
            },
            sort_keys=True,
        )
    )
    return 0 if result.status == "PASS" else 2


def command_acquire(
    root: Path,
    clone_root: Path,
    output: Path,
    *,
    workers: int,
    timeout: float,
    max_attempts: int,
    max_repositories: int | None,
) -> int:
    parity_path = output / PARITY_FILE
    if not parity_path.is_file() or json.loads(parity_path.read_text())["status"] != "PASS":
        raise SystemExit("parity gate has not passed; run the parity subcommand first")
    pairs, index = _load_inputs(root, clone_root)
    targets = _clone_targets(pairs, index)
    probed = ld.probe_read_only_mirrors(pairs, index)
    ld.write_json(
        {"read_only_mirror_incomplete_without_lazy_fetch": probed},
        clone_root / "read_only_mirror_probe.json",
    )
    targets = sorted({*targets, *probed})
    if max_repositories is not None:
        targets = targets[:max_repositories]
    LOGGER.info("acquisition_started", extra={"targets": len(targets), "workers": workers})
    shards = [targets[offset::workers] for offset in range(workers)]
    records: list[ld.AcquisitionRecord] = []
    with ThreadPoolExecutor(max_workers=workers) as pool:
        futures = [
            pool.submit(
                ld.acquire_pending,
                shard,
                clone_root,
                max_attempts=max_attempts,
                timeout_seconds=timeout,
            )
            for shard in shards
            if shard
        ]
        for future in futures:
            records.extend(future.result())
    states = Counter(record.state for record in records)
    print(json.dumps({"targets": len(targets), "states": dict(sorted(states.items()))}))
    return 0


def _directory_bytes(path: Path) -> int:
    return ld.directory_size_bytes(path) if path.is_dir() else 0


def command_run(root: Path, clone_root: Path, output: Path) -> int:
    started = time.monotonic()
    pairs, index = _load_inputs(root, clone_root)
    parity = ld.run_parity_gate(pairs, index, root / FROZEN_REPLAY)
    parity_digest = _write_parity(output, parity)
    if parity.status != "PASS":
        LOGGER.error("parity_failed_population_blocked", extra={"exact_rows": parity.exact_rows})
        print(json.dumps({"status": "PARITY_FAILED", "parity_sha256": parity_digest}))
        return 2
    reconciliation = ld.reconcile_pair_universe(root / AUDIT, root / FRAMEWORK, root / ATTRITION)

    def progress(position: int, total: int, repository: str) -> None:
        if position % 10 == 0 or position == total:
            LOGGER.info(
                "replay_progress",
                extra={"done": position, "total": total, "repository": repository},
            )

    results = ld.evaluate_pairs(pairs, index, root, progress=progress)
    acquisition_records = [record for record in ld.load_acquisition_records(clone_root).values()]
    summary = ld.build_summary(results)
    mechanisms = ld.build_mechanism_counts(results)
    outputs = {
        PAIRS_FILE: ld.write_pair_table(results, output / PAIRS_FILE),
        SUMMARY_FILE: ld.write_csv(summary, ld.SUMMARY_COLUMNS, output / SUMMARY_FILE),
        MECHANISM_FILE: ld.write_csv(mechanisms, ld.MECHANISM_COLUMNS, output / MECHANISM_FILE),
        ACQUISITION_FILE: ld.write_acquisition_log(acquisition_records, output / ACQUISITION_FILE),
        SCHEMA_FILE: ld.write_json(ld.schema_payload(), output / SCHEMA_FILE),
        PARITY_FILE: parity_digest,
    }
    inputs = {
        str(path): sha256_file(root / path)
        for path in (AUDIT, FRAMEWORK, ATTRITION, FROZEN_REPLAY, REVISION_SNAPSHOT)
    }
    inputs.update(
        {
            str(path.relative_to(root)): sha256_file(path)
            for path in sorted((root / FORENSIC_EVIDENCE).glob("*.json"))
        }
    )
    dirty = _git(root, "status", "--porcelain", "--", *CODE_FILES)
    outcome_counts = Counter(result.outcome for result in results)
    manifest = {
        "schema_version": ld.SCHEMA_VERSION,
        "analysis": "AMENDMENT-017 / ARD-051 bounded-versus-complete lock-path discrepancy",
        "claim_boundary": "Discrepancy rate between two measurement procedures. Not accuracy, "
        "not prevalence, not feasibility, not an outcome.",
        "code": {
            "git_head": _git(root, "rev-parse", "HEAD"),
            "uncommitted_changes_in_code_files": dirty.splitlines(),
            "code_file_sha256": {path: sha256_file(root / path) for path in CODE_FILES},
        },
        "environment": {
            "python": platform.python_version(),
            "git": ld.git_version(),
            "polars": pl.__version__,
            "pyarrow": pa.__version__,
            "platform": platform.platform(),
        },
        "constants": {
            "bootstrap_seed": ld.BOOTSTRAP_SEED,
            "bootstrap_replicates": ld.BOOTSTRAP_REPLICATES,
            "window_months": ld.WINDOW_MONTHS,
            "history_cap_commits": ld.HISTORY_CAP_COMMITS,
            "resource_bound_bytes": ld.RESOURCE_BOUND_BYTES,
            "replay_mode": "BENCHMARK_PRE_WINDOW",
        },
        "inputs_sha256": inputs,
        "parity": {
            "status": parity.status,
            "compared_rows": parity.compared_rows,
            "exact_rows": parity.exact_rows,
            "fields": list(parity.fields),
        },
        "reconciliation": asdict(reconciliation),
        "pair_count": len(results),
        "outcome_counts": dict(sorted(outcome_counts.items())),
        "bounded_rule_recomputation_mismatches": sum(
            (r.bounded_classification == "POSITIVE") != r.bounded_rule_recomputed_positive
            for r in results
        ),
        "runtime_seconds": round(time.monotonic() - started, 1),
        "clone_cache_bytes": _directory_bytes(clone_root),
        "outputs_sha256": outputs,
    }
    ld.write_json(manifest, output / MANIFEST_FILE)
    print(json.dumps({"status": "DONE", "pairs": len(results), "outcomes": dict(outcome_counts)}))
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("plan", "parity", "acquire", "run"))
    parser.add_argument("--output", type=Path, default=OUTPUT_ROOT)
    parser.add_argument("--clone-root", type=Path, default=CLONE_ROOT)
    parser.add_argument("--workers", type=int, default=3)
    parser.add_argument("--timeout", type=float, default=1800.0)
    parser.add_argument("--max-attempts", type=int, default=2)
    parser.add_argument("--max-repositories", type=int)
    parser.add_argument("--log-level", default="INFO")
    arguments = parser.parse_args()
    configure_logging(arguments.log_level)
    root = find_repository_root(Path(__file__))
    output = _resolve(root, arguments.output, must_be_under=OUTPUT_ROOT)
    clone_root = _resolve(root, arguments.clone_root, must_be_under=CLONE_ROOT)
    if arguments.command == "plan":
        return command_plan(root, clone_root)
    output.mkdir(parents=True, exist_ok=True)
    if arguments.command == "parity":
        return command_parity(root, clone_root, output)
    if arguments.command == "acquire":
        return command_acquire(
            root,
            clone_root,
            output,
            workers=arguments.workers,
            timeout=arguments.timeout,
            max_attempts=arguments.max_attempts,
            max_repositories=arguments.max_repositories,
        )
    return command_run(root, clone_root, output)


if __name__ == "__main__":
    sys.exit(main())
