from __future__ import annotations

from pathlib import Path

import polars as pl

ROOT = Path(__file__).resolve().parents[1]


def markdown_table(frame: pl.DataFrame) -> str:
    columns = frame.columns
    header = "| " + " | ".join(columns) + " |"
    rule = "|" + "|".join("---" for _ in columns) + "|"
    rows = [
        "| " + " | ".join("" if value is None else str(value) for value in row) + " |"
        for row in frame.iter_rows()
    ]
    return "\n".join([header, rule, *rows])


def main() -> None:
    sections = []
    for filename in (
        "candidate_yield.csv",
        "feasibility_results.csv",
        "advisory_availability.csv",
        "human_validation_summary.csv",
        "lock_path_classifications.csv",
        "lock_path_missed_causes.csv",
        "complexity_scores.csv",
        "complexity_sensitivity_summary.csv",
        "threshold_family_summary.csv",
    ):
        frame = pl.read_csv(ROOT / "data" / "derived" / filename)
        sections.append(f"## {filename}\n\n{markdown_table(frame)}")
    output = ROOT / "tables" / "reproduced_summary.md"
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(
        "# Reproduced aggregate summaries\n\n" + "\n\n".join(sections) + "\n"
    )
    print(output)


if __name__ == "__main__":
    main()
