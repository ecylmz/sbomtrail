from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass
from enum import StrEnum
from urllib.parse import parse_qs, unquote, urlparse

_GITHUB_SCP_RE = re.compile(
    r"^(?:ssh://)?git@github\.com(?::|/)(?P<path>.+)$",
    re.IGNORECASE,
)
_SWH_ORIGIN_QUALIFIER_RE = re.compile(r"(?:^|;)origin=(?P<origin>[^;]+)")


class IdentityRelation(StrEnum):
    DIRECT = "direct"
    RENAME = "rename"
    TRANSFER = "transfer"
    REDIRECT = "redirect"


@dataclass(frozen=True)
class RepositoryAlias:
    canonical_repository: str
    relation: IdentityRelation


@dataclass(frozen=True)
class RepositoryIdentity:
    raw_reference: str
    parsed_repository: str
    canonical_repository: str
    canonical_url: str
    relation: IdentityRelation
    is_fork: bool | None
    is_mirror: bool | None


def _unwrap_software_heritage_origin(value: str) -> str:
    qualifier = _SWH_ORIGIN_QUALIFIER_RE.search(value)
    if qualifier:
        return unquote(qualifier.group("origin"))

    parsed = urlparse(value)
    if parsed.netloc.lower() not in {
        "archive.softwareheritage.org",
        "www.archive.softwareheritage.org",
    }:
        return value
    query = parse_qs(parsed.query)
    origin_values = query.get("origin_url") or query.get("origin")
    if origin_values:
        return unquote(origin_values[0])
    marker = "/origin/"
    if marker in parsed.path:
        embedded = unquote(parsed.path.split(marker, 1)[1])
        embedded = embedded.removesuffix("/get/").removesuffix("/")
        if embedded.startswith(("http://", "https://", "git://", "git@")):
            return embedded
    return value


def _github_path(value: str) -> str:
    raw = _unwrap_software_heritage_origin(value.strip())
    scp_match = _GITHUB_SCP_RE.match(raw)
    if scp_match:
        return scp_match.group("path")

    candidate = raw
    if candidate.startswith("git+"):
        candidate = candidate[4:]
    if "://" not in candidate:
        candidate = f"https://github.com/{candidate}"
    parsed = urlparse(candidate)
    host = parsed.netloc.lower()
    parts = [part for part in parsed.path.strip("/").split("/") if part]
    if host in {"github.com", "www.github.com"}:
        return "/".join(parts)
    if host == "raw.githubusercontent.com":
        return "/".join(parts[:2])
    if host == "api.github.com" and len(parts) >= 3 and parts[0].lower() == "repos":
        return "/".join(parts[1:])
    raise ValueError(f"Not a GitHub repository reference: {value}")


def normalize_github_repository(value: str) -> str:
    """Normalize a GitHub URL, SSH reference, SWH origin, or owner/name pair."""
    parts = _github_path(value).split("/")
    if len(parts) < 2:
        raise ValueError(f"Missing owner/repository: {value}")
    owner, repository = parts[0].strip(), parts[1].strip()
    repository = repository.removesuffix(".git")
    if not owner or not repository:
        raise ValueError(f"Missing owner/repository: {value}")
    return f"{owner.lower()}/{repository.lower()}"


def resolve_repository_identity(
    value: str,
    *,
    aliases: Mapping[str, RepositoryAlias] | None = None,
    is_fork: bool | None = None,
    is_mirror: bool | None = None,
) -> RepositoryIdentity:
    """Resolve an explicit alias chain while preserving source and topology flags."""
    parsed = normalize_github_repository(value)
    canonical = parsed
    relation = IdentityRelation.DIRECT
    visited: set[str] = set()
    alias_map = aliases or {}
    while canonical in alias_map:
        if canonical in visited:
            raise ValueError(f"Repository alias cycle detected at {canonical}")
        visited.add(canonical)
        alias = alias_map[canonical]
        canonical = normalize_github_repository(alias.canonical_repository)
        relation = alias.relation
    return RepositoryIdentity(
        raw_reference=value,
        parsed_repository=parsed,
        canonical_repository=canonical,
        canonical_url=f"https://github.com/{canonical}",
        relation=relation,
        is_fork=is_fork,
        is_mirror=is_mirror,
    )
