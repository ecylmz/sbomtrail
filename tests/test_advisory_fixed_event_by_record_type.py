from __future__ import annotations

import importlib.util
from pathlib import Path

import polars as pl

SCRIPT = Path(__file__).resolve().parents[1] / "scripts/36_advisory_fixed_event_by_record_type.py"


def _load_script():  # type: ignore[no-untyped-def]
    spec = importlib.util.spec_from_file_location("advisory_fixed_event_script", SCRIPT)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_fixed_events_are_counted_with_and_without_malicious_records() -> None:
    fixed = '[{"introduced": "0"}, {"fixed": "1.0.0"}]'
    open_ended = '[{"introduced": "0"}]'
    entries = pl.DataFrame(
        {
            "advisory_source": ["osv-bulk"] * 5 + ["github-advisory-database"] * 2,
            "ecosystem": ["npm"] * 5 + ["npm"] * 2,
            "source_advisory_id": [
                "MAL-1",
                "MAL-2",
                "GHSA-a",
                "GHSA-b",
                "GHSA-c",
                "GHSA-a",
                "GHSA-d",
            ],
            "normalized_events_json": [
                open_ended,
                fixed,
                fixed,
                open_ended,
                fixed,
                fixed,
                open_ended,
            ],
        }
    )
    table = _load_script().fixed_event_by_record_type(entries)
    rows = {row["source"]: row for row in table.iter_rows(named=True)}
    osv = rows["osv-bulk"]
    assert (osv["entries"], osv["entries_with_fixed"], osv["mal_entries"]) == (5, 3, 2)
    assert (osv["entries_without_mal"], osv["entries_with_fixed_without_mal"]) == (3, 2)
    assert (osv["fixed_percent"], osv["fixed_percent_without_mal"]) == (60.0, 66.7)
    ghad = rows["github-advisory-database"]
    assert (ghad["entries"], ghad["mal_entries"], ghad["entries_without_mal"]) == (2, 0, 2)
    assert ghad["fixed_percent"] == ghad["fixed_percent_without_mal"] == 50.0
    assert table["source"].to_list() == sorted(table["source"].to_list())
