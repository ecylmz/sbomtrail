from __future__ import annotations

import subprocess
from pathlib import Path

import polars as pl

ROOT = Path(__file__).resolve().parents[1]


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


def test_release_contains_no_manuscript_or_report_products() -> None:
    forbidden_parts = {"figures", "manuscript", "reports", "supplementary", "tables"}
    for path in _tracked_paths():
        relative = path.relative_to(ROOT)
        assert not forbidden_parts.intersection(relative.parts), relative
        assert path.suffix.lower() not in {".pdf", ".tex"}, relative
        assert "generate_figure" not in path.name, relative
        assert "generate_table" not in path.name, relative
        assert "build_manuscript" not in path.name, relative


def test_release_contains_no_local_absolute_paths() -> None:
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
        else:
            text = path.read_text(encoding="utf-8", errors="ignore")
            for prefix in prefixes:
                assert prefix not in text, (path, prefix)
