from __future__ import annotations

from pathlib import Path

import polars as pl


def derived_data_directory() -> Path:
    """Return the artifact's derived-data directory."""
    return Path(__file__).resolve().parents[2] / "data" / "derived"


def read_derived(filename: str) -> pl.DataFrame:
    """Read one allowlisted aggregate CSV by basename."""
    path = derived_data_directory() / filename
    if path.parent != derived_data_directory() or path.suffix != ".csv":
        raise ValueError("filename must be a CSV basename")
    return pl.read_csv(path)
