from __future__ import annotations

from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field


class ProjectConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    code_name: str
    package_name: str
    protocol: Path
    rigor_reference: Path
    timezone: str = "Europe/Istanbul"
    random_seed: int = 20260718


class PhaseConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    current: int = Field(ge=0, le=10)
    outcomes_permitted: bool = False
    branch: Literal["undecided", "green", "yellow", "red"] = "undecided"
    status: Literal["active", "complete"] = "active"
    selected_ecosystem: Literal["npm", "Maven", "PyPI"] | None = None


class RootConfig(BaseModel):
    # Analytical sections are preserved without redefining or weakening them in Phase 0.
    model_config = ConfigDict(extra="allow")

    project: ProjectConfig
    phase: PhaseConfig


def find_repository_root(start: Path | None = None) -> Path:
    """Find the repository root from *start* or the current working directory."""
    current = (start or Path.cwd()).resolve()
    if current.is_file():
        current = current.parent
    for candidate in (current, *current.parents):
        project_marker = (candidate / "pyproject.toml").is_file()
        research_marker = (candidate / "AGENTS.md").is_file()
        public_marker = (candidate / "configs/revision_v1").is_dir()
        if project_marker and (research_marker or public_marker):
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


def load_project_config(path: Path | None = None) -> RootConfig:
    """Load project configuration and resolve repository-relative evidence paths."""
    if path is None:
        root = find_repository_root()
        config_path = root / "configs/project.yaml"
    else:
        config_path = path.resolve()
        try:
            root = find_repository_root(config_path)
        except FileNotFoundError:
            root = find_repository_root()
    config = RootConfig.model_validate(load_yaml_mapping(config_path))
    project = config.project
    protocol = project.protocol if project.protocol.is_absolute() else root / project.protocol
    rigor = (
        project.rigor_reference
        if project.rigor_reference.is_absolute()
        else root / project.rigor_reference
    )
    return config.model_copy(
        update={
            "project": project.model_copy(update={"protocol": protocol, "rigor_reference": rigor})
        }
    )
