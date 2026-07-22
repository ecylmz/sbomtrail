from __future__ import annotations

from pathlib import Path

import matplotlib.pyplot as plt
import numpy as np
import polars as pl

ROOT = Path(__file__).resolve().parents[1]
plt.rcParams["svg.hashsalt"] = "sbomtrail-feasibility-artifact-v1"
COLORS = {"npm": "#4C78A8", "Maven": "#E69F00", "PyPI": "#2A9D8F"}
STAGES = (
    "target_ecosystem_manifest",
    "generation_workflow_signal",
    "plausible_twelve_month_pre_post",
    "qualifying_historical_lock_path",
)


def save_svg(fig: plt.Figure, path: Path) -> None:
    fig.savefig(path, metadata={"Date": None})
    text = path.read_text(encoding="utf-8")
    path.write_text(
        "\n".join(line.rstrip() for line in text.splitlines()) + "\n",
        encoding="utf-8",
    )


def candidate_attrition() -> None:
    (ROOT / "figures").mkdir(parents=True, exist_ok=True)
    data = pl.read_csv(ROOT / "data" / "derived" / "candidate_yield.csv")
    data = data.filter(pl.col("view") == "ecosystem_attrition")
    fig, ax = plt.subplots(figsize=(6.6, 3.0))
    for ecosystem in ("npm", "Maven", "PyPI"):
        rows = data.filter(pl.col("ecosystem") == ecosystem)
        counts = np.array(
            [rows.filter(pl.col("stage") == stage).item(0, "count") for stage in STAGES]
        )
        ax.plot(
            range(4),
            counts / counts[0] * 100,
            marker="o",
            color=COLORS[ecosystem],
            label=ecosystem,
        )
    ax.set_xticks(
        range(4), ("Manifest", "Workflow signal", "12-month history", "Historical lock")
    )
    ax.set_ylabel("Retention from manifest (%)")
    ax.set_ylim(0, 100)
    ax.grid(axis="y", alpha=0.25)
    ax.legend(frameon=False)
    fig.tight_layout()
    save_svg(fig, ROOT / "figures" / "reproduced_candidate_attrition.svg")
    plt.close(fig)


def validation_estimates() -> None:
    data = pl.read_csv(ROOT / "data" / "derived" / "human_validation_summary.csv")
    metrics = data.filter(
        pl.col("metric").is_in(
            [
                "workflow_positive_predictive_value",
                "workflow_negative_predictive_value",
                "temporal_combined_correctness",
            ]
        )
        & (pl.col("ecosystem") == "overall")
    )
    fig, ax = plt.subplots(figsize=(5.2, 2.8))
    y = np.arange(metrics.height)
    estimate = metrics["estimate"].to_numpy()
    lower = metrics["ci95_lower"].to_numpy()
    upper = metrics["ci95_upper"].to_numpy()
    ax.errorbar(
        estimate, y, xerr=np.vstack((estimate - lower, upper - estimate)), fmt="o"
    )
    ax.set_yticks(y, metrics["metric"].to_list())
    ax.set_xlim(0.75, 1.01)
    ax.set_xlabel("Estimate")
    ax.grid(axis="x", alpha=0.25)
    fig.tight_layout()
    save_svg(fig, ROOT / "figures" / "reproduced_validation_estimates.svg")
    plt.close(fig)


if __name__ == "__main__":
    candidate_attrition()
    validation_estimates()
