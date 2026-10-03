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
    prefixes = tuple("/" + name + "/" for name in ("Users", "Volumes", "home"))
    for path in _tracked_paths():
        if path.suffix.lower() == ".parquet":
            frame = pl.read_parquet(path)
            for column, dtype in frame.schema.items():
                if dtype == pl.String:
                    for prefix in prefixes:
                        assert (
                            not frame[column].fill_null("").str.contains(prefix, literal=True).any()
                        ), (path, column)
            continue
        text = path.read_text(encoding="utf-8", errors="ignore")
        for prefix in prefixes:
            assert prefix not in text, (path, prefix)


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
    assert (
        causes.filter(pl.col("primary_root_cause") == "bounded_history_truncation")["cases"].sum()
        == 1
    )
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
    modes = dict(replay["mapping_status"].value_counts().iter_rows())
    assert modes == {"READY": 25, "FROZEN_API_EVIDENCE": 11}, modes
    ready = replay.join(differences, on="case_id").filter(pl.col("mapping_status") == "READY")
    positives = ready.filter(pl.col("expected_human_classification") == "POSITIVE")
    negatives = ready.filter(pl.col("expected_human_classification") == "NEGATIVE")
    assert positives.height == 10
    assert positives.filter(pl.col("classification") == "POSITIVE").height == 10
    assert negatives.height == 12
    assert negatives.filter(pl.col("classification") == "POSITIVE").height == 0
    return {
        "local_git_cases": modes["READY"],
        "carried_over_cases": modes["FROZEN_API_EVIDENCE"],
        "human_positive_recovered": 10,
        "human_negative_classified_positive": 0,
    }


def _lock_discrepancy_counts() -> dict[str, int]:
    pairs = pl.read_parquet(ROOT / "data/evidence/lock_discrepancy/lock_discrepancy_pairs.parquet")
    assert pairs.height == 286
    outcomes = dict(pairs["outcome"].value_counts().iter_rows())
    assert outcomes.get("BOUNDED_POSITIVE_REPLAY_NEGATIVE", 0) == 0
    assert outcomes["REPLAY_INDETERMINATE"] == 8
    pooled = pairs.filter(
        pl.col("ecosystem").is_in(["npm", "PyPI"])
        & (pl.col("window_stratum") != "structurally_negative")
    )
    disagreements = pooled.filter(pl.col("outcome") == "BOUNDED_NEGATIVE_REPLAY_POSITIVE").height
    assert (pooled.height, disagreements) == (50, 13)
    return {"pairs": pairs.height, "pooled_pairs": pooled.height, "pooled_disagreements": 13}


def _advisory_counts() -> dict[str, int]:
    advisory = ROOT / "data/evidence/revision_v1/advisory"
    entries = pl.read_parquet(advisory / "advisory_entries.parquet")
    assert entries.height == 296_685
    table = pl.read_csv(advisory / "advisory_fixed_event_by_record_type.csv")
    row = table.filter((pl.col("source") == "osv-bulk") & (pl.col("ecosystem") == "npm")).row(
        0, named=True
    )
    assert (row["entries"], row["entries_with_fixed"], row["mal_entries"]) == (
        224_893,
        7_072,
        216_200,
    )
    assert (row["entries_without_mal"], row["entries_with_fixed_without_mal"]) == (8_693, 7_046)
    return {"affected_entries": entries.height}


def main() -> int:
    _assert_artifact_scope()
    _assert_no_local_paths()
    result = {
        "advisory": _advisory_counts(),
        "bounded_measurement": _bounded_measurement_counts(),
        "history_benchmark": _history_benchmark_counts(),
        "lock_discrepancy": _lock_discrepancy_counts(),
        "status": "PASS",
    }
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
