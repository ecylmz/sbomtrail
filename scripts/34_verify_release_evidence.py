#!/usr/bin/env python3
"""Verify the released machine-readable evidence and artifact scope."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

import polars as pl

ROOT = Path(__file__).resolve().parents[1]
BOUNDED = ROOT / "data/evidence/bounded_measurement"


def _tracked_paths() -> tuple[Path, ...]:
    if (ROOT / ".git").exists():
        output = subprocess.run(
            ["git", "ls-files", "--cached", "--others", "--exclude-standard"],
            cwd=ROOT,
            check=True,
            capture_output=True,
            text=True,
        ).stdout
        return tuple(
            path for line in output.splitlines() if line if (path := ROOT / line).is_file()
        )
    ignored = {".mypy_cache", ".pytest_cache", ".ruff_cache", ".venv", "__pycache__"}
    return tuple(
        path
        for path in ROOT.rglob("*")
        if path.is_file() and not ignored.intersection(path.relative_to(ROOT).parts)
    )


def _assert_artifact_scope() -> None:
    forbidden_parts = {"figures", "manuscript", "reports", "supplementary", "tables"}
    forbidden_suffixes = {".pdf", ".tex"}
    for path in _tracked_paths():
        relative = path.relative_to(ROOT)
        assert not forbidden_parts.intersection(relative.parts), relative
        assert path.suffix.lower() not in forbidden_suffixes, relative
        assert "generate_figure" not in path.name, relative
        assert "generate_table" not in path.name, relative
        assert "build_manuscript" not in path.name, relative


def _assert_no_local_paths() -> None:
    private_workspace_prefix = "/" + "Users/emrecan/"
    for path in _tracked_paths():
        if path.suffix.lower() in {".parquet"}:
            frame = pl.read_parquet(path)
            for column, dtype in frame.schema.items():
                if dtype == pl.String:
                    assert not frame[column].fill_null("").str.contains(
                        private_workspace_prefix, literal=True
                    ).any(), (path, column)
            continue
        if path.is_file():
            text = path.read_text(encoding="utf-8", errors="ignore")
            assert private_workspace_prefix not in text, path


def _bounded_measurement_counts() -> dict[str, object]:
    candidates = pl.read_csv(BOUNDED / "candidate_yield.csv").filter(
        pl.col("view") == "ecosystem_attrition"
    )
    expected_stages = {
        "Maven": [102, 19, 4, 0],
        "PyPI": [230, 115, 10, 0],
        "npm": [213, 153, 22, 7],
    }
    for ecosystem, counts in expected_stages.items():
        observed = (
            candidates.filter(pl.col("ecosystem") == ecosystem)
            .sort("stage_order")["count"]
            .to_list()
        )
        assert observed == counts, (ecosystem, observed)

    validation = pl.read_csv(BOUNDED / "human_validation_summary.csv")
    overall = validation.filter(pl.col("ecosystem") == "overall")
    expected_validation = {
        "workflow_positive_predictive_value": (0.901827, 0.829, 0.953),
        "workflow_negative_predictive_value": (0.972287, 0.906, 0.997),
        "temporal_combined_correctness": (65 / 66, 0.919, 0.997),
    }
    for metric, (estimate, lower, upper) in expected_validation.items():
        row = overall.filter(pl.col("metric") == metric).row(0, named=True)
        assert abs(float(row["estimate"]) - estimate) < 1e-6
        assert round(float(row["ci95_lower"]), 3) == lower
        assert round(float(row["ci95_upper"]), 3) == upper

    classifications = pl.read_csv(BOUNDED / "lock_path_classifications.csv")
    total = classifications.filter(pl.col("ecosystem") == "overall").row(0, named=True)
    assert (
        total["candidates"],
        total["qualifying"],
        total["not_qualifying"],
        total["not_assessable"],
    ) == (36, 17, 16, 3)

    causes = pl.read_csv(BOUNDED / "lock_path_missed_causes.csv")
    assert causes["cases"].sum() == 10
    assert causes.filter(pl.col("primary_root_cause") == "bounded_history_truncation")[
        "cases"
    ].sum() == 1
    assert causes["cases_requiring_nondefault_ref"].sum() == 0
    return {
        "bounded_stage_counts": expected_stages,
        "bounded_positive_recovery": "7/17",
        "observed_misses": 10,
    }


def _history_benchmark_counts() -> dict[str, int]:
    replay = pl.read_parquet(ROOT / "data/evidence/revision_v1_human_benchmark_replay.parquet")
    differences = pl.read_parquet(ROOT / "data/evidence/revision_v1_human_benchmark_diffs.parquet")
    assert replay.height == 36
    assert replay.filter(pl.col("classification") == "POSITIVE").height == 17
    assert replay.filter(pl.col("classification") == "NEGATIVE").height == 19

    human_positive = differences.filter(pl.col("expected_human_classification") == "POSITIVE")
    human_negative = differences.filter(pl.col("expected_human_classification") == "NEGATIVE")
    human_unknown = differences.filter(pl.col("expected_human_classification").is_null())
    assert human_positive.height == 17
    assert human_positive.filter(pl.col("observed_classification") == "POSITIVE").height == 17
    assert human_negative.height == 16
    assert human_negative.filter(pl.col("observed_classification") == "POSITIVE").height == 0
    assert human_unknown.height == 3
    return {
        "human_positive_recovered": 17,
        "human_negative_classified_positive": 0,
        "human_not_assessable": 3,
    }


def _advisory_counts() -> dict[str, int]:
    entries = pl.read_parquet(ROOT / "data/evidence/revision_v1/advisory/advisory_entries.parquet")
    assert entries.height == 296_685
    mapped = entries.filter(pl.col("cross_source_mapping_id").is_not_null())
    assert mapped.height == 68_454
    assert mapped["cross_source_mapping_id"].n_unique() == 21_771
    return {
        "affected_entries": entries.height,
        "mapped_entries": mapped.height,
        "comparison_components": mapped["cross_source_mapping_id"].n_unique(),
    }


def main() -> int:
    _assert_artifact_scope()
    _assert_no_local_paths()
    result = {
        "advisory": _advisory_counts(),
        "bounded_measurement": _bounded_measurement_counts(),
        "history_benchmark": _history_benchmark_counts(),
        "status": "PASS",
    }
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
