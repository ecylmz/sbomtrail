#!/usr/bin/env python3
"""Run the label-blind frozen-human-compatible lock-history replay."""

from __future__ import annotations

import argparse
import json
from dataclasses import asdict
from pathlib import Path

from sbomtrail.config import find_repository_root
from sbomtrail.revision.human_benchmark_replay import (
    build_case_diffs,
    config_bundle_sha256,
    evaluate_blocking_gate,
    load_and_verify_benchmark_contract,
    load_benchmark_case_index,
    load_frozen_expected_labels,
    replay_benchmark_cases,
    summarize_coverage,
    write_case_diffs,
    write_replay_rows,
)


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Replay lock-history evidence without loading human classification labels."
    )
    parser.add_argument(
        "--config",
        type=Path,
        default=Path("configs/revision_v1/human_benchmarks.yaml"),
    )
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument(
        "--compare-frozen-labels",
        action="store_true",
        help="after label-blind replay, compare the immutable rows with frozen labels",
    )
    parser.add_argument("--diff-output", type=Path)
    arguments = parser.parse_args()

    root = find_repository_root()
    config_path = arguments.config if arguments.config.is_absolute() else root / arguments.config
    output_path = arguments.output if arguments.output.is_absolute() else root / arguments.output
    contract = load_and_verify_benchmark_contract(root, config_path)
    cases = load_benchmark_case_index(root, contract)
    rows = replay_benchmark_cases(cases, contract.window_months)
    coverage = summarize_coverage(cases, rows, contract.expected_case_count)
    output_hash = write_replay_rows(rows, output_path)
    diff_summary = None
    if arguments.compare_frozen_labels:
        if arguments.diff_output is None:
            raise SystemExit("--diff-output is required with --compare-frozen-labels")
        diff_path = (
            arguments.diff_output
            if arguments.diff_output.is_absolute()
            else root / arguments.diff_output
        )
        diffs = build_case_diffs(rows, load_frozen_expected_labels(contract))
        diff_summary = {
            "output": str(diff_path),
            "output_sha256": write_case_diffs(diffs, diff_path),
            "status_counts": {
                status: sum(row.comparison_status == status for row in diffs)
                for status in sorted({row.comparison_status for row in diffs})
            },
            "blocking_gate": asdict(evaluate_blocking_gate(contract, rows)),
        }
    print(
        json.dumps(
            {
                "mode": "label_blind_benchmark_compatible_lock_replay",
                "config_bundle_sha256": config_bundle_sha256(contract),
                "output": str(output_path),
                "output_sha256": output_hash,
                "coverage": asdict(coverage),
                "frozen_label_comparison": diff_summary,
            },
            sort_keys=True,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
