from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml


def find_repository_root(start: Path | None = None) -> Path:
    """Find the repository root from *start* or the current working directory."""
    current = (start or Path.cwd()).resolve()
    if current.is_file():
        current = current.parent
    for candidate in (current, *current.parents):
        project_marker = (candidate / "pyproject.toml").is_file()
        public_marker = (candidate / "configs/revision_v1").is_dir()
        if project_marker and public_marker:
            return candidate
    raise FileNotFoundError(f"Could not find SBOMTrail repository root from: {current}")


def load_yaml_mapping(path: Path) -> dict[str, Any]:
    """Load a YAML document and require a mapping at its root."""
    if not path.is_file():
        raise FileNotFoundError(f"Configuration file not found: {path}")
    loaded = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(loaded, dict):
        raise ValueError(f"Configuration root must be a mapping: {path}")
    return loaded
