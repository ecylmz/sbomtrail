#!/usr/bin/env python3
"""Count explicit fixed events in advisory entries, with and without MAL- records.

Reads the normalized advisory entries and writes one CSV row per source and ecosystem.
An entry has a fixed event when its normalized events contain the key "fixed". An entry
is a malicious-package record when its source advisory identifier starts with "MAL-".
"""

from __future__ import annotations

import argparse
from pathlib import Path

import polars as pl

ENTRIES = Path("data/evidence/revision_v1/advisory/advisory_entries.parquet")
OUTPUT = Path("data/evidence/revision_v1/advisory/advisory_fixed_event_by_record_type.csv")
MALICIOUS_PREFIX = "MAL-"
FIXED_MARKER = '"fixed"'

COLUMNS = (
    "source",
    "ecosystem",
    "entries",
    "entries_with_fixed",
    "fixed_percent",
    "mal_entries",
    "entries_without_mal",
    "entries_with_fixed_without_mal",
    "fixed_percent_without_mal",
)


def fixed_event_by_record_type(entries: pl.DataFrame) -> pl.DataFrame:
    """Return counts and percentages per source and ecosystem, sorted by both."""
    flagged = entries.with_columns(
        pl.col("normalized_events_json").str.contains(FIXED_MARKER, literal=True).alias("_fixed"),
        pl.col("source_advisory_id").str.starts_with(MALICIOUS_PREFIX).alias("_mal"),
    )
    counts = (
        flagged.group_by(pl.col("advisory_source").alias("source"), "ecosystem")
        .agg(
            pl.len().alias("entries"),
            pl.col("_fixed").sum().alias("entries_with_fixed"),
            pl.col("_mal").sum().alias("mal_entries"),
            (pl.col("_fixed") & ~pl.col("_mal")).sum().alias("entries_with_fixed_without_mal"),
        )
        .with_columns(
            (pl.col("entries") - pl.col("mal_entries")).alias("entries_without_mal"),
        )
        .with_columns(
            (100 * pl.col("entries_with_fixed") / pl.col("entries"))
            .round(1)
            .alias("fixed_percent"),
            (100 * pl.col("entries_with_fixed_without_mal") / pl.col("entries_without_mal"))
            .round(1)
            .alias("fixed_percent_without_mal"),
        )
    )
    return counts.select(COLUMNS).sort("source", "ecosystem")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--entries", type=Path, default=ENTRIES)
    parser.add_argument("--output", type=Path, default=OUTPUT)
    arguments = parser.parse_args()
    table = fixed_event_by_record_type(pl.read_parquet(arguments.entries))
    arguments.output.parent.mkdir(parents=True, exist_ok=True)
    table.write_csv(arguments.output)
    print(table)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
