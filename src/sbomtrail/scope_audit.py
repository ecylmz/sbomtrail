from __future__ import annotations

import base64
import csv
import hashlib
import json
import os
import re
import subprocess
import tarfile
import time
import zipfile
from collections import defaultdict
from collections.abc import Iterable
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from typing import Any

import duckdb
import httpx
import polars as pl

from sbomtrail.phase1_identity import _decode_json_documents, _github_reference_from_sbom

FREEZE_DATE = date(2026, 7, 18)
ECOSYSTEMS = ("npm", "Maven", "PyPI")
OSV_ARCHIVE_NAMES = {
    "npm": "npm-all-2026-07-18.zip",
    "Maven": "Maven-all-2026-07-18.zip",
    "PyPI": "PyPI-all-2026-07-18.zip",
}
GHAD_ECOSYSTEM_NAMES = {"npm": "npm", "Maven": "maven", "PyPI": "pypi"}
CODE_SEARCH_QUERIES = (
    '"anchore/sbom-action" path:.github/workflows',
    '"microsoft/sbom-tool" path:.github/workflows',
    '"sbom-tool generate" path:.github/workflows',
    '"spdx-sbom-generator" path:.github/workflows',
    '"CycloneDX/gh-" path:.github/workflows',
    '"syft packages" path:.github/workflows',
    '"syft scan" path:.github/workflows',
    '"aquasecurity/trivy-action" cyclonedx path:.github/workflows',
)
GRAPHQL_MANIFEST_DIRECTORIES = (
    "packages",
    "apps",
    "services",
    "web",
    "frontend",
    "backend",
    "client",
    "server",
    "python",
    "java",
    "src",
)
_GRAPHQL_TREE_FIELDS = "\n".join(
    f"""
    {directory}: object(expression: "HEAD:{directory}") {{
      ... on Tree {{
        entries {{
          name
          type
          object {{
            ... on Tree {{
              entries {{ name type }}
            }}
          }}
        }}
      }}
    }}
    """
    for directory in GRAPHQL_MANIFEST_DIRECTORIES
)
CODE_SEARCH_AUDIT_QUERY = f"""
query(
  $owner: String!,
  $name: String!,
  $workflowExpr: String!,
  $workflowPath: String!
) {{
  repository(owner: $owner, name: $name) {{
    nameWithOwner
    isFork
    isArchived
    createdAt
    pushedAt
    defaultBranchRef {{
      name
      target {{
        ... on Commit {{
          workflowHistory: history(first: 100, path: $workflowPath) {{
            nodes {{ committedDate }}
            pageInfo {{ hasNextPage }}
          }}
        }}
      }}
    }}
    root: object(expression: "HEAD:") {{
      ... on Tree {{ entries {{ name type }} }}
    }}
    workflow: object(expression: $workflowExpr) {{
      ... on Blob {{ byteSize text }}
    }}
    {_GRAPHQL_TREE_FIELDS}
  }}
}}
"""

_MANIFEST_BASENAMES = {
    "package.json",
    "package-lock.json",
    "npm-shrinkwrap.json",
    "pom.xml",
    "pyproject.toml",
    "setup.py",
    "setup.cfg",
    "poetry.lock",
    "pdm.lock",
    "uv.lock",
    "Pipfile",
    "Pipfile.lock",
}
_WORKFLOW_PATTERN = re.compile(r"^\.github/workflows/[^/]+\.(?:yml|yaml)$", re.IGNORECASE)
_REQUIREMENTS_PATTERN = re.compile(r"(^|/)requirements(?:[-_.][^/]*)?\.txt$", re.IGNORECASE)
_NON_PROJECT_SEGMENTS = {
    ".github",
    "bench",
    "benchmark",
    "benchmarks",
    "demo",
    "demos",
    "doc",
    "docs",
    "example",
    "examples",
    "fixture",
    "fixtures",
    "integration",
    "site",
    "test",
    "testdata",
    "tests",
    "vendor",
    "vendored",
    "website",
}
_GENERATION_SIGNAL_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("anchore-sbom-action", re.compile(r"anchore/sbom-action@", re.IGNORECASE)),
    (
        "cyclonedx-action",
        re.compile(
            r"(cyclonedx/(?:cyclonedx|gh)-|cyclonedx-gomod|cyclonedx-npm|cyclonedx-py)",
            re.IGNORECASE,
        ),
    ),
    (
        "microsoft-sbom-tool",
        re.compile(r"(microsoft/sbom-tool|sbom-tool\s+generate)", re.IGNORECASE),
    ),
    ("spdx-sbom-generator", re.compile(r"spdx-sbom-generator", re.IGNORECASE)),
    (
        "syft-generation",
        re.compile(r"(anchore/syft|syft\s+(?:packages|scan)|syft-action@)", re.IGNORECASE),
    ),
    (
        "trivy-sbom-generation",
        re.compile(
            r"(aquasecurity/trivy-action@[\s\S]{0,1200}(?:cyclonedx|spdx)|"
            r"trivy[\s\S]{0,240}(?:--format[ =](?:cyclonedx|spdx)|"
            r"format:\s*(?:cyclonedx|spdx)))",
            re.IGNORECASE,
        ),
    ),
)

PARSER_COMPLEXITY = {
    "npm": (
        2.0,
        "One standard resolved lockfile family (package-lock v1/v2/v3); "
        "workspace and optional-scope handling remain non-trivial.",
    ),
    "Maven": (
        5.0,
        "pom.xml is declarative rather than a resolved dependency snapshot; "
        "parents, profiles, properties, scopes, and plugin resolution add heterogeneity.",
    ),
    "PyPI": (
        5.0,
        "Multiple manifest and lockfile families with markers, extras, indexes, "
        "and tool-specific resolution semantics.",
    ),
}
PLANNING_COSTS = {
    "npm": (0.08, 0.20),
    "Maven": (0.15, 0.35),
    "PyPI": (0.12, 0.30),
}


def _parse_datetime(value: str | None) -> datetime | None:
    if not value:
        return None
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def _iso_date(value: datetime | None) -> str | None:
    return value.date().isoformat() if value is not None else None


def _github_token() -> str:
    for key in ("GH_TOKEN", "GITHUB_TOKEN"):
        value = os.environ.get(key)
        if value:
            return value
    result = subprocess.run(
        ["gh", "auth", "token"],
        check=True,
        capture_output=True,
        text=True,
    )
    token = result.stdout.strip()
    if not token:
        raise RuntimeError("GitHub authentication is required for the Phase 2 audit")
    return token


class GitHubCacheClient:
    """Read-through immutable cache for outcome-blind GitHub metadata."""

    def __init__(self, cache_root: Path, *, token: str | None = None) -> None:
        self.cache_root = cache_root
        self.cache_root.mkdir(parents=True, exist_ok=True)
        self.client = httpx.Client(
            base_url="https://api.github.com",
            headers={
                "Accept": "application/vnd.github+json",
                "Authorization": f"Bearer {token or _github_token()}",
                "X-GitHub-Api-Version": "2022-11-28",
                "User-Agent": "SBOMTrail-outcome-blind-scope-audit",
            },
            follow_redirects=True,
            timeout=60.0,
        )

    def close(self) -> None:
        self.client.close()

    def _cache_path(self, url: str) -> Path:
        digest = hashlib.sha256(url.encode("utf-8")).hexdigest()
        return self.cache_root / f"{digest}.json"

    def get_json(
        self,
        path_or_url: str,
        *,
        params: dict[str, str] | None = None,
    ) -> tuple[Any, dict[str, str]]:
        request = self.client.build_request("GET", path_or_url, params=params)
        url = str(request.url)
        cache_path = self._cache_path(url)
        if cache_path.is_file():
            cached = json.loads(cache_path.read_text(encoding="utf-8"))
            status_code = int(cached.get("status_code", 200))
            if status_code >= 400:
                request_for_error = httpx.Request("GET", url)
                response_for_error = httpx.Response(
                    status_code,
                    request=request_for_error,
                )
                cached_payload = cached.get("payload")
                message = (
                    cached_payload.get("message") if isinstance(cached_payload, dict) else None
                )
                raise httpx.HTTPStatusError(
                    f"GitHub API {status_code}: {message or 'cached request failed'}",
                    request=request_for_error,
                    response=response_for_error,
                )
            return cached["payload"], cached["response_headers"]

        last_error: Exception | None = None
        for attempt in range(1, 5):
            try:
                response = self.client.send(request)
                selected_headers = {
                    key.lower(): value
                    for key, value in response.headers.items()
                    if key.lower()
                    in {
                        "etag",
                        "last-modified",
                        "link",
                        "x-github-request-id",
                        "x-ratelimit-limit",
                        "x-ratelimit-remaining",
                        "x-ratelimit-reset",
                    }
                }
                try:
                    payload: Any = response.json()
                except json.JSONDecodeError:
                    payload = {"message": response.text[:1000]}
                record = {
                    "request_url": url,
                    "retrieved_at": datetime.now(tz=UTC).isoformat(),
                    "status_code": response.status_code,
                    "response_headers": selected_headers,
                    "body_sha256": hashlib.sha256(response.content).hexdigest(),
                    "payload": payload,
                }
                cache_path.write_text(
                    json.dumps(record, indent=2, sort_keys=True) + "\n",
                    encoding="utf-8",
                )
                if response.status_code >= 400:
                    message = payload.get("message") if isinstance(payload, dict) else None
                    raise httpx.HTTPStatusError(
                        f"GitHub API {response.status_code}: {message or 'request failed'}",
                        request=request,
                        response=response,
                    )
                return payload, selected_headers
            except (httpx.HTTPError, OSError) as error:
                last_error = error
                if isinstance(error, httpx.HTTPStatusError) and error.response.status_code in {
                    401,
                    403,
                    404,
                    422,
                }:
                    raise
                if attempt < 4:
                    time.sleep(float(2 ** (attempt - 1)))
        raise RuntimeError(f"GitHub metadata request failed: {url}") from last_error

    def post_graphql(
        self,
        query: str,
        variables: dict[str, str],
    ) -> dict[str, Any]:
        body = {"query": query, "variables": variables}
        body_bytes = json.dumps(body, sort_keys=True).encode("utf-8")
        key = "https://api.github.com/graphql#" + hashlib.sha256(body_bytes).hexdigest()
        cache_path = self._cache_path(key)
        if cache_path.is_file():
            cached = json.loads(cache_path.read_text(encoding="utf-8"))
            payload = cached.get("payload")
            if not isinstance(payload, dict):
                raise ValueError("Cached GraphQL payload is not an object")
            if payload.get("errors") and not payload.get("data"):
                raise RuntimeError(f"Cached GraphQL request failed: {payload['errors']}")
            return payload

        response = self.client.post("/graphql", json=body)
        payload = response.json()
        selected_headers = {
            key.lower(): value
            for key, value in response.headers.items()
            if key.lower()
            in {
                "etag",
                "x-github-request-id",
                "x-ratelimit-limit",
                "x-ratelimit-remaining",
                "x-ratelimit-reset",
                "x-ratelimit-resource",
            }
        }
        record = {
            "request_url": "https://api.github.com/graphql",
            "request_body_sha256": hashlib.sha256(body_bytes).hexdigest(),
            "retrieved_at": datetime.now(tz=UTC).isoformat(),
            "status_code": response.status_code,
            "response_headers": selected_headers,
            "body_sha256": hashlib.sha256(response.content).hexdigest(),
            "payload": payload,
        }
        cache_path.write_text(
            json.dumps(record, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )
        response.raise_for_status()
        if not isinstance(payload, dict):
            raise ValueError("GraphQL payload is not an object")
        if payload.get("errors") and not payload.get("data"):
            raise RuntimeError(f"GraphQL request failed: {payload['errors']}")
        return payload


def relevant_repository_paths(tree_payload: dict[str, Any]) -> list[dict[str, Any]]:
    tree = tree_payload.get("tree")
    if not isinstance(tree, list):
        return []
    rows: list[dict[str, Any]] = []
    for item in tree:
        if not isinstance(item, dict) or item.get("type") != "blob":
            continue
        path = item.get("path")
        if not isinstance(path, str):
            continue
        basename = path.rsplit("/", 1)[-1]
        if (
            basename in _MANIFEST_BASENAMES
            or _REQUIREMENTS_PATTERN.search(path)
            or _WORKFLOW_PATTERN.match(path)
        ):
            rows.append(
                {
                    "path": path,
                    "sha": item.get("sha"),
                    "size": item.get("size"),
                }
            )
    return sorted(rows, key=lambda row: str(row["path"]))


def detect_generation_signals(workflow_text: str) -> list[str]:
    return [
        signal for signal, pattern in _GENERATION_SIGNAL_PATTERNS if pattern.search(workflow_text)
    ]


def classify_repository_paths(paths: Iterable[str]) -> dict[str, dict[str, list[str]]]:
    by_ecosystem: dict[str, dict[str, list[str]]] = {
        ecosystem: {"manifests": [], "resolved_locks": []} for ecosystem in ECOSYSTEMS
    }
    for path in sorted(set(paths)):
        if not project_relevant_path(path):
            continue
        basename = path.rsplit("/", 1)[-1]
        if basename == "package.json":
            by_ecosystem["npm"]["manifests"].append(path)
        elif basename in {"package-lock.json", "npm-shrinkwrap.json"}:
            by_ecosystem["npm"]["resolved_locks"].append(path)
        elif basename == "pom.xml":
            by_ecosystem["Maven"]["manifests"].append(path)
        elif basename in {"pyproject.toml", "setup.py", "setup.cfg", "Pipfile"} or (
            _REQUIREMENTS_PATTERN.search(path)
        ):
            by_ecosystem["PyPI"]["manifests"].append(path)
        elif basename in {"poetry.lock", "pdm.lock", "uv.lock", "Pipfile.lock"}:
            by_ecosystem["PyPI"]["resolved_locks"].append(path)
    for ecosystem in ECOSYSTEMS:
        manifest_directories = {
            path.rpartition("/")[0] for path in by_ecosystem[ecosystem]["manifests"]
        }
        by_ecosystem[ecosystem]["resolved_locks"] = [
            path
            for path in by_ecosystem[ecosystem]["resolved_locks"]
            if path.rpartition("/")[0] in manifest_directories
        ]
    return by_ecosystem


def project_relevant_path(path: str) -> bool:
    directory_segments = path.rsplit("/", 1)[0].lower().split("/") if "/" in path else []
    return not any(segment in _NON_PROJECT_SEGMENTS for segment in directory_segments)


def _blob_text(client: GitHubCacheClient, repository: str, sha: str) -> str:
    payload, _ = client.get_json(f"/repos/{repository}/git/blobs/{sha}")
    if not isinstance(payload, dict):
        return ""
    content = payload.get("content")
    if payload.get("encoding") != "base64" or not isinstance(content, str):
        return ""
    try:
        return base64.b64decode(content).decode("utf-8")
    except (ValueError, UnicodeDecodeError):
        return ""


def _link_url(headers: dict[str, str], relation: str) -> str | None:
    for part in headers.get("link", "").split(","):
        match = re.search(r'<([^>]+)>;\s*rel="([^"]+)"', part)
        if match and match.group(2) == relation:
            return match.group(1)
    return None


def path_history_bounds(
    client: GitHubCacheClient,
    repository: str,
    path: str,
) -> tuple[datetime | None, datetime | None, int | None]:
    payload, headers = client.get_json(
        f"/repos/{repository}/commits",
        params={"path": path, "per_page": "1"},
    )
    if not isinstance(payload, list) or not payload:
        return None, None, 0

    newest = _commit_datetime(payload[0])
    last_url = _link_url(headers, "last")
    count: int | None = 1
    oldest_payload = payload
    if last_url:
        page_match = re.search(r"[?&]page=(\d+)", last_url)
        count = int(page_match.group(1)) if page_match else None
        oldest_payload, _ = client.get_json(last_url)
    oldest = (
        _commit_datetime(oldest_payload[-1])
        if isinstance(oldest_payload, list) and oldest_payload
        else None
    )
    return oldest, newest, count


def _commit_datetime(item: Any) -> datetime | None:
    if not isinstance(item, dict):
        return None
    commit = item.get("commit")
    if not isinstance(commit, dict):
        return None
    committer = commit.get("committer")
    author = commit.get("author")
    for value in (committer, author):
        if isinstance(value, dict) and isinstance(value.get("date"), str):
            return _parse_datetime(value["date"])
    return None


def _seed_repositories(
    identity_map_path: Path,
    wild_seed_path: Path | None = None,
    search_seed_path: Path | None = None,
) -> dict[str, list[str]]:
    frame = pl.read_parquet(identity_map_path).filter(
        pl.col("source_id").is_in(["nocera-adoption", "novikov-policy"])
        & (pl.col("identity_status") == "normalized")
    )
    result: dict[str, list[str]] = defaultdict(list)
    for source_id, repository in frame.select("source_id", "canonical_repository").iter_rows():
        if repository is not None:
            result[str(repository)].append(str(source_id))
    if wild_seed_path is not None and wild_seed_path.is_file():
        wild = pl.read_parquet(wild_seed_path)
        for repository in wild.get_column("canonical_repository").to_list():
            result[str(repository)].append("wild-sboms")
    if search_seed_path is not None and search_seed_path.is_file():
        search = pl.read_parquet(search_seed_path)
        for repository in search.get_column("canonical_repository").to_list():
            result[str(repository)].append("github-code-search")
    return {repository: sorted(set(sources)) for repository, sources in result.items()}


def collect_code_search_seeds(
    cache_root: Path,
    existing_repositories: set[str],
    *,
    limit: int = 500,
) -> pl.DataFrame:
    client = GitHubCacheClient(cache_root)
    rows: list[dict[str, Any]] = []
    seen = set(existing_repositories)
    try:
        for query_rank, query in enumerate(CODE_SEARCH_QUERIES, start=1):
            payload, _ = client.get_json(
                "/search/code",
                params={"q": query, "per_page": "100", "page": "1"},
            )
            if not isinstance(payload, dict) or not isinstance(payload.get("items"), list):
                continue
            for result_rank, item in enumerate(payload["items"], start=1):
                if not isinstance(item, dict):
                    continue
                repository_data = item.get("repository")
                if not isinstance(repository_data, dict):
                    continue
                full_name = repository_data.get("full_name")
                path = item.get("path")
                if not isinstance(full_name, str) or not isinstance(path, str):
                    continue
                repository = full_name.lower()
                if repository in seen:
                    continue
                seen.add(repository)
                rows.append(
                    {
                        "canonical_repository": repository,
                        "source_id": "github-code-search",
                        "query": query,
                        "query_rank": query_rank,
                        "result_rank": result_rank,
                        "matched_path": path,
                        "matched_blob_sha": item.get("sha"),
                        "evidence_role": "bounded_workflow_recall_only",
                    }
                )
                if len(rows) >= limit:
                    break
            if len(rows) >= limit:
                break
    finally:
        client.close()
    return pl.DataFrame(rows, infer_schema_length=None)


def _graphql_tree_paths(repository: dict[str, Any]) -> list[str]:
    paths: list[str] = []
    root = repository.get("root")
    if isinstance(root, dict) and isinstance(root.get("entries"), list):
        for entry in root["entries"]:
            if (
                isinstance(entry, dict)
                and entry.get("type") == "blob"
                and isinstance(entry.get("name"), str)
            ):
                paths.append(entry["name"])
    for directory in GRAPHQL_MANIFEST_DIRECTORIES:
        tree = repository.get(directory)
        if not isinstance(tree, dict) or not isinstance(tree.get("entries"), list):
            continue
        for entry in tree["entries"]:
            if not isinstance(entry, dict) or not isinstance(entry.get("name"), str):
                continue
            first_path = f"{directory}/{entry['name']}"
            if entry.get("type") == "blob":
                paths.append(first_path)
                continue
            nested = entry.get("object")
            if not isinstance(nested, dict) or not isinstance(nested.get("entries"), list):
                continue
            for child in nested["entries"]:
                if (
                    isinstance(child, dict)
                    and child.get("type") == "blob"
                    and isinstance(child.get("name"), str)
                ):
                    paths.append(f"{first_path}/{child['name']}")
    return sorted(set(paths))


def _graphql_history_dates(history: Any) -> tuple[list[datetime], bool]:
    if not isinstance(history, dict):
        return [], False
    nodes = history.get("nodes")
    dates: list[datetime] = []
    if isinstance(nodes, list):
        for node in nodes:
            if not isinstance(node, dict):
                continue
            parsed = _parse_datetime(_string_or_none(node.get("committedDate")))
            if parsed is not None:
                dates.append(parsed)
    page_info = history.get("pageInfo")
    has_more = bool(page_info.get("hasNextPage")) if isinstance(page_info, dict) else False
    return dates, has_more


def _graphql_lock_history_dates(
    client: GitHubCacheClient,
    repository: str,
    lock_paths: list[str],
) -> dict[str, tuple[list[datetime], bool]]:
    if not lock_paths:
        return {}
    owner, name = repository.split("/", 1)
    variable_definitions = ["$owner: String!", "$name: String!"]
    fields = []
    variables = {"owner": owner, "name": name}
    for index, path in enumerate(lock_paths):
        variable = f"path{index}"
        variable_definitions.append(f"${variable}: String!")
        variables[variable] = path
        fields.append(
            f"""
            lock{index}: history(first: 100, path: ${variable}) {{
              nodes {{ committedDate }}
              pageInfo {{ hasNextPage }}
            }}
            """
        )
    query = f"""
    query({", ".join(variable_definitions)}) {{
      repository(owner: $owner, name: $name) {{
        defaultBranchRef {{
          target {{
            ... on Commit {{
              {"".join(fields)}
            }}
          }}
        }}
      }}
    }}
    """
    payload = client.post_graphql(query, variables)
    data = payload.get("data")
    repository_data = data.get("repository") if isinstance(data, dict) else None
    branch = repository_data.get("defaultBranchRef") if isinstance(repository_data, dict) else None
    target = branch.get("target") if isinstance(branch, dict) else None
    if not isinstance(target, dict):
        return {}
    return {
        path: _graphql_history_dates(target.get(f"lock{index}"))
        for index, path in enumerate(lock_paths)
    }


def _audit_code_search_repository(
    client: GitHubCacheClient,
    seed: dict[str, Any],
) -> list[dict[str, Any]]:
    requested = str(seed["canonical_repository"])
    workflow_path = str(seed["matched_path"])
    owner, name = requested.split("/", 1)
    try:
        payload = client.post_graphql(
            CODE_SEARCH_AUDIT_QUERY,
            {
                "owner": owner,
                "name": name,
                "workflowExpr": f"HEAD:{workflow_path}",
                "workflowPath": workflow_path,
            },
        )
        data = payload.get("data")
        repository = data.get("repository") if isinstance(data, dict) else None
        if not isinstance(repository, dict):
            raise ValueError("Code-search repository is unavailable through GraphQL")
        canonical = str(repository.get("nameWithOwner") or requested).lower()
        branch = repository.get("defaultBranchRef")
        target = branch.get("target") if isinstance(branch, dict) else None
        workflow_history = target.get("workflowHistory") if isinstance(target, dict) else None
        workflow_dates, workflow_history_truncated = _graphql_history_dates(workflow_history)
        introduction = (
            min(workflow_dates) if workflow_dates and not workflow_history_truncated else None
        )
        workflow = repository.get("workflow")
        workflow_text = ""
        if isinstance(workflow, dict) and isinstance(workflow.get("text"), str):
            workflow_text = workflow["text"]
        generation_signals = detect_generation_signals(workflow_text)
        generation_workflows = [workflow_path] if generation_signals else []
        created_at = _parse_datetime(_string_or_none(repository.get("createdAt")))
        pushed_at = _parse_datetime(_string_or_none(repository.get("pushedAt")))
        plausible_pre_post = bool(
            introduction is not None
            and created_at is not None
            and created_at <= introduction - timedelta(days=365)
            and introduction.date() + timedelta(days=365) <= FREEZE_DATE
            and pushed_at is not None
            and pushed_at.date() >= introduction.date() + timedelta(days=365)
        )
        path_classes = classify_repository_paths(_graphql_tree_paths(repository))
        lock_paths = sorted(
            {path for ecosystem in ECOSYSTEMS for path in path_classes[ecosystem]["resolved_locks"]}
        )
        lock_histories = (
            _graphql_lock_history_dates(client, canonical, lock_paths)
            if generation_workflows and introduction is not None
            else {}
        )
        rows: list[dict[str, Any]] = []
        for ecosystem in ECOSYSTEMS:
            manifests = path_classes[ecosystem]["manifests"]
            locks = path_classes[ecosystem]["resolved_locks"]
            if not manifests:
                continue
            oldest_lock_dates = [
                min(dates)
                for path in locks
                for dates, _ in [lock_histories.get(path, ([], False))]
                if dates
            ]
            earliest_lock = min(oldest_lock_dates, default=None)
            historical_lock = bool(
                earliest_lock is not None
                and introduction is not None
                and earliest_lock <= introduction - timedelta(days=365)
            )
            rows.append(
                {
                    "canonical_repository": canonical,
                    "requested_repository": requested,
                    "source_ids": ["github-code-search"],
                    "ecosystem": ecosystem,
                    "github_status": "available",
                    "is_fork": bool(repository.get("isFork")),
                    "is_archived": bool(repository.get("isArchived")),
                    "created_at": _iso_date(created_at),
                    "pushed_at": _iso_date(pushed_at),
                    "default_branch": (branch.get("name") if isinstance(branch, dict) else None),
                    "tree_truncated": False,
                    "manifest_paths": manifests,
                    "resolved_lock_paths": locks,
                    "workflow_paths": [workflow_path],
                    "generation_workflows": generation_workflows,
                    "generation_signals": generation_signals,
                    "introduction_proxy_date": _iso_date(introduction),
                    "plausible_pre_post": plausible_pre_post,
                    "earliest_lock_history_date": _iso_date(earliest_lock),
                    "historical_resolved_lock_available": historical_lock,
                    "snapshot_date": FREEZE_DATE.isoformat(),
                    "notes": (
                        "Bounded code-search recall; GraphQL manifest enumeration "
                        "covers root and frozen conventional directories to depth two. "
                        "Workflow histories over 100 path commits are not assigned "
                        "an introduction proxy."
                    ),
                }
            )
        if rows:
            return rows
        return [
            {
                "canonical_repository": canonical,
                "requested_repository": requested,
                "source_ids": ["github-code-search"],
                "ecosystem": "none_detected",
                "github_status": "available",
                "is_fork": bool(repository.get("isFork")),
                "is_archived": bool(repository.get("isArchived")),
                "created_at": _iso_date(created_at),
                "pushed_at": _iso_date(pushed_at),
                "default_branch": (branch.get("name") if isinstance(branch, dict) else None),
                "tree_truncated": False,
                "manifest_paths": [],
                "resolved_lock_paths": [],
                "workflow_paths": [workflow_path],
                "generation_workflows": generation_workflows,
                "generation_signals": generation_signals,
                "introduction_proxy_date": _iso_date(introduction),
                "plausible_pre_post": plausible_pre_post,
                "earliest_lock_history_date": None,
                "historical_resolved_lock_available": False,
                "snapshot_date": FREEZE_DATE.isoformat(),
                "notes": (
                    "Bounded code-search recall; no target-ecosystem manifest "
                    "was found in the frozen GraphQL path enumeration."
                ),
            }
        ]
    except (httpx.HTTPError, OSError, RuntimeError, ValueError) as error:
        return [
            {
                "canonical_repository": requested,
                "requested_repository": requested,
                "source_ids": ["github-code-search"],
                "ecosystem": "unresolved",
                "github_status": f"unavailable:{type(error).__name__}",
                "is_fork": None,
                "is_archived": None,
                "created_at": None,
                "pushed_at": None,
                "default_branch": None,
                "tree_truncated": None,
                "manifest_paths": [],
                "resolved_lock_paths": [],
                "workflow_paths": [workflow_path],
                "generation_workflows": [],
                "generation_signals": [],
                "introduction_proxy_date": None,
                "plausible_pre_post": False,
                "earliest_lock_history_date": None,
                "historical_resolved_lock_available": False,
                "snapshot_date": FREEZE_DATE.isoformat(),
                "notes": f"Bounded code-search GraphQL audit failed: {error}",
            }
        ]


def collect_code_search_candidate_audit(
    search_seed_path: Path,
    cache_root: Path,
) -> pl.DataFrame:
    seeds = pl.read_parquet(search_seed_path).to_dicts()
    client = GitHubCacheClient(cache_root)
    rows: list[dict[str, Any]] = []
    try:
        with ThreadPoolExecutor(max_workers=8) as executor:
            for index, result in enumerate(
                executor.map(
                    lambda seed: _audit_code_search_repository(client, seed),
                    seeds,
                ),
                start=1,
            ):
                rows.extend(result)
                if index % 25 == 0 or index == len(seeds):
                    print(f"Phase 2 code-search GraphQL audit: {index}/{len(seeds)} repositories")
    finally:
        client.close()
    return pl.DataFrame(rows, infer_schema_length=None).sort(["requested_repository", "ecosystem"])


def select_wild_candidate_seeds(
    root: Path,
    existing_repositories: set[str],
    *,
    limit: int = 500,
) -> pl.DataFrame:
    wild_root = root / "data/cache/datasets/wild-sboms"
    temporary = root / "data/cache/duckdb-temp/phase2-wild"
    temporary.mkdir(parents=True, exist_ok=True)
    connection = duckdb.connect()
    connection.execute("PRAGMA threads=2")
    connection.execute("PRAGMA memory_limit='6GB'")
    connection.execute("PRAGMA preserve_insertion_order=false")
    connection.execute(f"PRAGMA temp_directory='{temporary}'")
    existing = pl.DataFrame({"canonical_repository": sorted(existing_repositories)})
    connection.register("existing_seeds", existing.to_arrow())
    sboms = (
        f"read_csv('{wild_root / 'sboms-01.csv.zstd'}', "
        "columns={'sha1':'VARCHAR','sha1_git':'VARCHAR','swhid':'VARCHAR',"
        "'score':'DOUBLE','standard':'VARCHAR','version':'VARCHAR','format':'VARCHAR'}, "
        "header=true, compression='zstd', strict_mode=false, null_padding=true)"
    )
    filenames = (
        f"read_csv('{wild_root / 'sboms-02-filenames.csv.zstd'}', "
        "columns={'sha1':'VARCHAR','filename':'VARCHAR'}, "
        "header=true, compression='zstd', strict_mode=false, null_padding=true)"
    )
    revisions = (
        f"read_csv('{wild_root / 'sboms-04-revisions.csv.zstd'}', "
        "columns={'swhid':'VARCHAR','earliest_swhid':'VARCHAR',"
        "'earliest_ts':'BIGINT','rev_occurrences':'BIGINT'}, "
        "header=true, compression='zstd', strict_mode=false, null_padding=true)"
    )
    connection.execute(
        f"""
        CREATE TEMP TABLE persistent_content AS
        SELECT
            sbom.swhid,
            coalesce(max(sbom.score), 0.0) AS quality_score,
            max(revision.rev_occurrences) AS revision_occurrences,
            coalesce(min(revision.earliest_ts), 0) AS earliest_observed_ts
        FROM {sboms} AS sbom
        INNER JOIN {filenames} AS filename USING (sha1)
        INNER JOIN {revisions} AS revision USING (swhid)
        WHERE revision.rev_occurrences >= 2
          AND regexp_matches(
                lower(filename.filename),
                '(^|[^a-z])(sbom|bom)([^a-z]|$)'
              )
        GROUP BY sbom.swhid
        HAVING coalesce(max(sbom.score), 0.0) >= 5.0
           AND coalesce(min(revision.earliest_ts), 0)
               BETWEEN 1199145600 AND 1735689599
        ORDER BY
            revision_occurrences DESC,
            quality_score DESC,
            sbom.swhid
        LIMIT 10000
        """
    )
    content_rows = connection.sql(
        """
        SELECT
            swhid,
            revision_occurrences,
            quality_score,
            earliest_observed_ts
        FROM persistent_content
        """
    ).fetchall()
    connection.close()
    content = {
        str(swhid): (int(revisions), float(score), int(earliest))
        for swhid, revisions, score, earliest in content_rows
    }

    github_pattern = re.compile(
        r"^https?://(?:www\.)?github\.com/([^/]+/[^/?#]+)",
        re.IGNORECASE,
    )
    origin_path = wild_root / "sboms-03-origins.csv.zstd"
    process = subprocess.Popen(
        ["zstd", "-dc", str(origin_path)],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
    )
    if process.stdout is None:
        raise RuntimeError("zstd origin stream did not expose stdout")
    reader = csv.reader(process.stdout)
    selected: dict[str, tuple[int, float, int, int]] = {}
    worst_repository: str | None = None
    worst_key: tuple[int, float, str] | None = None
    scanned = 0
    matched = 0
    for row in reader:
        if len(row) < 2 or row[0] == "swhid":
            continue
        scanned += 1
        if scanned % 10_000_000 == 0:
            print(f"Phase 2 Wild origins: {scanned} rows scanned, {matched} selected-SWHID matches")
        metrics = content.get(row[0])
        if metrics is None:
            continue
        match = github_pattern.match(row[1])
        if match is None:
            continue
        repository = re.sub(r"\.git$", "", match.group(1), flags=re.IGNORECASE).lower()
        if repository in existing_repositories:
            continue
        revision_count, score, earliest = metrics
        matched += 1
        current = selected.get(repository)
        if current is not None:
            current_revisions, current_score, current_earliest, current_matches = current
            if (revision_count, score) > (current_revisions, current_score):
                current_revisions = revision_count
                current_score = score
            selected[repository] = (
                current_revisions,
                current_score,
                min(current_earliest, earliest),
                current_matches + 1,
            )
            if repository == worst_repository:
                worst_repository, worst_key = _worst_wild_candidate(selected)
            continue
        candidate_key = (-revision_count, -score, repository)
        if len(selected) < limit:
            selected[repository] = (revision_count, score, earliest, 1)
            if len(selected) == limit:
                worst_repository, worst_key = _worst_wild_candidate(selected)
            continue
        if worst_repository is not None and worst_key is not None and candidate_key < worst_key:
            del selected[worst_repository]
            selected[repository] = (revision_count, score, earliest, 1)
            worst_repository, worst_key = _worst_wild_candidate(selected)
    process.stdout.close()
    stderr = process.stderr.read() if process.stderr is not None else ""
    return_code = process.wait()
    if return_code != 0:
        raise RuntimeError(f"zstd origin stream failed: {stderr[:500]}")
    selected_rows = [
        (
            repository,
            metrics[0],
            metrics[1],
            metrics[2],
            metrics[3],
        )
        for repository, metrics in sorted(
            selected.items(),
            key=lambda item: (-item[1][0], -item[1][1], item[0]),
        )
    ]
    return pl.DataFrame(
        selected_rows,
        schema=[
            "canonical_repository",
            "max_revision_occurrences",
            "max_quality_score",
            "earliest_observed_ts",
            "matched_origin_count",
        ],
        orient="row",
    ).with_columns(
        pl.lit("wild-sboms").alias("source_id"),
        pl.lit("revision_and_filename_recall_only").alias("evidence_role"),
    )


def _worst_wild_candidate(
    selected: dict[str, tuple[int, float, int, int]],
) -> tuple[str, tuple[int, float, str]]:
    repository, metrics = max(
        selected.items(),
        key=lambda item: (-item[1][0], -item[1][1], item[0]),
    )
    return repository, (-metrics[0], -metrics[1], repository)


def _collect_candidate_repository_audit_batch(
    identity_map_path: Path,
    wild_seed_path: Path,
    cache_root: Path,
    repositories: set[str],
) -> pl.DataFrame:
    seeds = {
        repository: sources
        for repository, sources in _seed_repositories(
            identity_map_path,
            wild_seed_path,
        ).items()
        if repository in repositories
    }
    client = GitHubCacheClient(cache_root)
    rows: list[dict[str, Any]] = []
    try:
        for index, (repository, sources) in enumerate(sorted(seeds.items()), start=1):
            try:
                metadata, _ = client.get_json(f"/repos/{repository}")
                if not isinstance(metadata, dict):
                    raise ValueError("Repository metadata is not an object")
                canonical = str(metadata.get("full_name") or repository).lower()
                default_branch = str(metadata.get("default_branch") or "")
                tree_payload, _ = client.get_json(
                    f"/repos/{canonical}/git/trees/{default_branch}",
                    params={"recursive": "1"},
                )
                if not isinstance(tree_payload, dict):
                    raise ValueError("Repository tree is not an object")
                relevant = relevant_repository_paths(tree_payload)
                workflow_rows = [
                    item for item in relevant if _WORKFLOW_PATTERN.match(str(item["path"]))
                ]
                generation_workflows: list[str] = []
                generation_signals: set[str] = set()
                workflow_introductions: list[datetime] = []
                for workflow in workflow_rows:
                    sha = workflow.get("sha")
                    if not isinstance(sha, str):
                        continue
                    text = _blob_text(client, canonical, sha)
                    signals = detect_generation_signals(text)
                    if not signals:
                        continue
                    workflow_path = str(workflow["path"])
                    generation_workflows.append(workflow_path)
                    generation_signals.update(signals)
                    oldest, _, _ = path_history_bounds(client, canonical, workflow_path)
                    if oldest is not None:
                        workflow_introductions.append(oldest)

                introduction = min(workflow_introductions, default=None)
                created_at = _parse_datetime(_string_or_none(metadata.get("created_at")))
                pushed_at = _parse_datetime(_string_or_none(metadata.get("pushed_at")))
                plausible_pre_post = bool(
                    introduction is not None
                    and created_at is not None
                    and created_at <= introduction - timedelta(days=365)
                    and introduction.date() + timedelta(days=365) <= FREEZE_DATE
                    and pushed_at is not None
                    and pushed_at.date() >= introduction.date() + timedelta(days=365)
                )
                path_classes = classify_repository_paths(str(item["path"]) for item in relevant)
                detected_ecosystem = False
                for ecosystem in ECOSYSTEMS:
                    manifests = path_classes[ecosystem]["manifests"]
                    locks = path_classes[ecosystem]["resolved_locks"]
                    if not manifests:
                        continue
                    detected_ecosystem = True
                    historical_lock = False
                    earliest_lock: datetime | None = None
                    if generation_workflows and introduction is not None:
                        for lock_path in locks:
                            oldest, _, _ = path_history_bounds(client, canonical, lock_path)
                            if oldest is not None and (
                                earliest_lock is None or oldest < earliest_lock
                            ):
                                earliest_lock = oldest
                        historical_lock = bool(
                            earliest_lock is not None
                            and earliest_lock <= introduction - timedelta(days=365)
                        )
                    rows.append(
                        {
                            "canonical_repository": canonical,
                            "requested_repository": repository,
                            "source_ids": sources,
                            "ecosystem": ecosystem,
                            "github_status": "available",
                            "is_fork": bool(metadata.get("fork")),
                            "is_archived": bool(metadata.get("archived")),
                            "created_at": _iso_date(created_at),
                            "pushed_at": _iso_date(pushed_at),
                            "default_branch": default_branch,
                            "tree_truncated": bool(tree_payload.get("truncated")),
                            "manifest_paths": manifests,
                            "resolved_lock_paths": locks,
                            "workflow_paths": [str(item["path"]) for item in workflow_rows],
                            "generation_workflows": sorted(generation_workflows),
                            "generation_signals": sorted(generation_signals),
                            "introduction_proxy_date": _iso_date(introduction),
                            "plausible_pre_post": plausible_pre_post,
                            "earliest_lock_history_date": _iso_date(earliest_lock),
                            "historical_resolved_lock_available": historical_lock,
                            "snapshot_date": FREEZE_DATE.isoformat(),
                            "notes": (
                                "Current structural metadata only; generation signal is "
                                "not an S3 classification and introduction is a path-history proxy."
                            ),
                        }
                    )
                if not detected_ecosystem:
                    rows.append(
                        {
                            "canonical_repository": canonical,
                            "requested_repository": repository,
                            "source_ids": sources,
                            "ecosystem": "none_detected",
                            "github_status": "available",
                            "is_fork": bool(metadata.get("fork")),
                            "is_archived": bool(metadata.get("archived")),
                            "created_at": _iso_date(created_at),
                            "pushed_at": _iso_date(pushed_at),
                            "default_branch": default_branch,
                            "tree_truncated": bool(tree_payload.get("truncated")),
                            "manifest_paths": [],
                            "resolved_lock_paths": [],
                            "workflow_paths": [str(item["path"]) for item in workflow_rows],
                            "generation_workflows": sorted(generation_workflows),
                            "generation_signals": sorted(generation_signals),
                            "introduction_proxy_date": _iso_date(introduction),
                            "plausible_pre_post": plausible_pre_post,
                            "earliest_lock_history_date": None,
                            "historical_resolved_lock_available": False,
                            "snapshot_date": FREEZE_DATE.isoformat(),
                            "notes": (
                                "GitHub repository recovered, but no project-relevant "
                                "npm, Maven, or PyPI manifest was detected."
                            ),
                        }
                    )
            except (httpx.HTTPError, OSError, ValueError) as error:
                rows.append(
                    {
                        "canonical_repository": repository,
                        "requested_repository": repository,
                        "source_ids": sources,
                        "ecosystem": "unresolved",
                        "github_status": f"unavailable:{type(error).__name__}",
                        "is_fork": None,
                        "is_archived": None,
                        "created_at": None,
                        "pushed_at": None,
                        "default_branch": None,
                        "tree_truncated": None,
                        "manifest_paths": [],
                        "resolved_lock_paths": [],
                        "workflow_paths": [],
                        "generation_workflows": [],
                        "generation_signals": [],
                        "introduction_proxy_date": None,
                        "plausible_pre_post": False,
                        "earliest_lock_history_date": None,
                        "historical_resolved_lock_available": False,
                        "snapshot_date": FREEZE_DATE.isoformat(),
                        "notes": f"Outcome-blind GitHub metadata unavailable: {error}",
                    }
                )
            if index % 10 == 0 or index == len(seeds):
                print(f"Phase 2 GitHub metadata: {index}/{len(seeds)} repositories")
    finally:
        client.close()
    return pl.DataFrame(rows, infer_schema_length=None)


def collect_candidate_repository_audit(
    identity_map_path: Path,
    wild_seed_path: Path,
    cache_root: Path,
) -> pl.DataFrame:
    seeds = sorted(
        _seed_repositories(
            identity_map_path,
            wild_seed_path,
        )
    )
    batches = [set(seeds[offset::4]) for offset in range(4)]
    with ThreadPoolExecutor(max_workers=4) as executor:
        frames = list(
            executor.map(
                lambda batch: _collect_candidate_repository_audit_batch(
                    identity_map_path,
                    wild_seed_path,
                    cache_root,
                    batch,
                ),
                batches,
            )
        )
    return pl.concat(frames, how="vertical_relaxed").sort(["requested_repository", "ecosystem"])


def _string_or_none(value: Any) -> str | None:
    return value if isinstance(value, str) else None


def _purl_ecosystems(document: dict[str, Any]) -> set[str]:
    sbom = document.get("sbom")
    if not isinstance(sbom, dict):
        return set()
    packages = sbom.get("packages")
    if not isinstance(packages, list):
        return set()
    ecosystems: set[str] = set()
    for package in packages:
        if not isinstance(package, dict):
            continue
        for external in package.get("externalRefs", []):
            if not isinstance(external, dict):
                continue
            locator = external.get("referenceLocator")
            if not isinstance(locator, str):
                continue
            lower = locator.lower()
            if lower.startswith("pkg:npm/"):
                ecosystems.add("npm")
            elif lower.startswith("pkg:maven/"):
                ecosystems.add("Maven")
            elif lower.startswith("pkg:pypi/"):
                ecosystems.add("PyPI")
    return ecosystems


def measure_control_pool(
    archive_path: Path,
    candidate_repositories: set[str],
) -> tuple[dict[str, int], int]:
    controls: dict[str, set[str]] = {ecosystem: set() for ecosystem in ECOSYSTEMS}
    invalid_documents = 0
    with zipfile.ZipFile(archive_path) as archive:
        members = sorted(
            (info for info in archive.infolist() if not info.is_dir()),
            key=lambda info: info.filename,
        )
        for index, member in enumerate(members, start=1):
            try:
                documents = _decode_json_documents(archive.read(member))
            except (json.JSONDecodeError, UnicodeDecodeError):
                invalid_documents += 1
                continue
            for document in documents:
                reference = _github_reference_from_sbom(document)
                if reference is None:
                    invalid_documents += 1
                    continue
                try:
                    from sbomtrail.identity import normalize_github_repository

                    repository = normalize_github_repository(reference)
                except ValueError:
                    invalid_documents += 1
                    continue
                if repository in candidate_repositories:
                    continue
                for ecosystem in _purl_ecosystems(document):
                    controls[ecosystem].add(repository)
            if index % 10000 == 0 or index == len(members):
                print(f"Phase 2 control feasibility: {index}/{len(members)} archive members")
    return {ecosystem: len(values) for ecosystem, values in controls.items()}, invalid_documents


def measure_osv_fixed_coverage(archive_path: Path) -> dict[str, int]:
    advisory_ids: set[str] = set()
    advisory_ids_with_fixed: set[str] = set()
    packages: set[str] = set()
    affected_records = 0
    affected_records_with_fixed = 0
    invalid_records = 0
    withdrawn_records = 0
    with zipfile.ZipFile(archive_path) as archive:
        for member in archive.infolist():
            if member.is_dir():
                continue
            try:
                record = json.loads(archive.read(member))
            except (json.JSONDecodeError, UnicodeDecodeError):
                invalid_records += 1
                continue
            if not isinstance(record, dict):
                invalid_records += 1
                continue
            if record.get("withdrawn"):
                withdrawn_records += 1
                continue
            advisory_id = str(record.get("id") or member.filename)
            affected = record.get("affected")
            if not isinstance(affected, list):
                continue
            record_has_affected = False
            record_has_fixed = False
            for item in affected:
                if not isinstance(item, dict):
                    continue
                package = item.get("package")
                if isinstance(package, dict) and isinstance(package.get("name"), str):
                    packages.add(package["name"])
                affected_records += 1
                record_has_affected = True
                has_fixed = any(
                    isinstance(event, dict) and bool(event.get("fixed"))
                    for range_item in item.get("ranges", [])
                    if isinstance(range_item, dict)
                    for event in range_item.get("events", [])
                    if isinstance(event, dict)
                )
                if has_fixed:
                    affected_records_with_fixed += 1
                    record_has_fixed = True
            if record_has_affected:
                advisory_ids.add(advisory_id)
            if record_has_fixed:
                advisory_ids_with_fixed.add(advisory_id)
    return {
        "advisories": len(advisory_ids),
        "advisories_with_fixed": len(advisory_ids_with_fixed),
        "packages": len(packages),
        "affected_records": affected_records,
        "affected_records_with_fixed": affected_records_with_fixed,
        "invalid_records": invalid_records,
        "withdrawn_records": withdrawn_records,
    }


def measure_ghad_fixed_coverage(archive_path: Path) -> dict[str, dict[str, int]]:
    totals = {
        ecosystem: {
            "advisories": 0,
            "advisories_with_fixed": 0,
            "affected_records": 0,
            "affected_records_with_fixed": 0,
        }
        for ecosystem in ECOSYSTEMS
    }
    with tarfile.open(archive_path, "r:gz") as archive:
        for member in archive:
            if not member.isfile() or not member.name.endswith(".json"):
                continue
            handle = archive.extractfile(member)
            if handle is None:
                continue
            try:
                record = json.loads(handle.read())
            except (json.JSONDecodeError, UnicodeDecodeError):
                continue
            if not isinstance(record, dict) or record.get("withdrawn"):
                continue
            advisory_ecosystems: set[str] = set()
            fixed_ecosystems: set[str] = set()
            affected = record.get("affected")
            if not isinstance(affected, list):
                continue
            for item in affected:
                if not isinstance(item, dict):
                    continue
                package = item.get("package")
                raw_ecosystem = (
                    str(package.get("ecosystem", "")).lower() if isinstance(package, dict) else ""
                )
                ecosystem = next(
                    (
                        name
                        for name, ghad_name in GHAD_ECOSYSTEM_NAMES.items()
                        if raw_ecosystem == ghad_name
                    ),
                    None,
                )
                if ecosystem is None:
                    continue
                totals[ecosystem]["affected_records"] += 1
                advisory_ecosystems.add(ecosystem)
                has_fixed = any(
                    isinstance(event, dict) and bool(event.get("fixed"))
                    for range_item in item.get("ranges", [])
                    if isinstance(range_item, dict)
                    for event in range_item.get("events", [])
                    if isinstance(event, dict)
                )
                if has_fixed:
                    totals[ecosystem]["affected_records_with_fixed"] += 1
                    fixed_ecosystems.add(ecosystem)
            for ecosystem in advisory_ecosystems:
                totals[ecosystem]["advisories"] += 1
            for ecosystem in fixed_ecosystems:
                totals[ecosystem]["advisories_with_fixed"] += 1
    return totals


def build_scope_metrics(
    candidate_audit: pl.DataFrame,
    control_counts: dict[str, int],
    control_invalid: int,
    osv_metrics: dict[str, dict[str, int]],
    ghad_metrics: dict[str, dict[str, int]],
    *,
    elapsed_seconds: float,
) -> pl.DataFrame:
    computed_at = datetime.now(tz=UTC).isoformat()
    total_seed_count = candidate_audit.get_column("requested_repository").n_unique()
    recovered_seed_count = (
        candidate_audit.filter(pl.col("github_status") == "available")
        .get_column("requested_repository")
        .n_unique()
    )
    rows: list[dict[str, Any]] = []

    def add(
        ecosystem: str,
        metric: str,
        value: float,
        denominator: float | None,
        unit: str,
        source_ids: list[str],
        notes: str,
        threshold: str | None = None,
        passes: bool | None = None,
    ) -> None:
        rows.append(
            {
                "ecosystem": ecosystem,
                "metric": metric,
                "value": value,
                "denominator": denominator,
                "unit": unit,
                "source_ids": source_ids,
                "computed_at": computed_at,
                "notes": notes,
                "decision_threshold": threshold,
                "passes_threshold": passes,
            }
        )

    for ecosystem in ECOSYSTEMS:
        frame = candidate_audit.filter(
            (pl.col("ecosystem") == ecosystem)
            & (pl.col("github_status") == "available")
            & (pl.col("is_fork") == False)  # noqa: E712
            & (pl.col("is_archived") == False)  # noqa: E712
            & (pl.col("tree_truncated") == False)  # noqa: E712
        )
        candidate_count = frame.get_column("canonical_repository").n_unique()
        signal_frame = frame.filter(pl.col("generation_workflows").list.len() > 0)
        signal_count = signal_frame.get_column("canonical_repository").n_unique()
        pre_post_frame = signal_frame.filter(pl.col("plausible_pre_post"))
        pre_post_count = pre_post_frame.get_column("canonical_repository").n_unique()
        historical_lock_count = (
            pre_post_frame.filter(pl.col("historical_resolved_lock_available"))
            .get_column("canonical_repository")
            .n_unique()
        )
        current_lock_count = (
            signal_frame.filter(pl.col("resolved_lock_paths").list.len() > 0)
            .get_column("canonical_repository")
            .n_unique()
        )
        controls = control_counts[ecosystem]
        osv = osv_metrics[ecosystem]
        ghad = ghad_metrics[ecosystem]
        osv_rate = (
            osv["affected_records_with_fixed"] / osv["affected_records"]
            if osv["affected_records"]
            else 0.0
        )
        ghad_rate = (
            ghad["affected_records_with_fixed"] / ghad["affected_records"]
            if ghad["affected_records"]
            else 0.0
        )
        lock_rate = historical_lock_count / pre_post_count if pre_post_count else 0.0
        control_ratio = controls / signal_count if signal_count else 0.0
        false_positive_proxy = candidate_count - signal_count

        add(
            ecosystem,
            "github_identity_recovery_rate",
            recovered_seed_count / total_seed_count if total_seed_count else 0.0,
            float(total_seed_count),
            "proportion",
            [
                "nocera-adoption",
                "novikov-policy",
                "wild-sboms",
                "github-code-search",
                "github-api",
            ],
            "Repository/API recovery among the complete ready-source seed union.",
            ">=0.90",
            recovered_seed_count / total_seed_count >= 0.90,
        )
        add(
            ecosystem,
            "ready_source_candidate_count",
            float(candidate_count),
            None,
            "repository",
            [
                "nocera-adoption",
                "novikov-policy",
                "wild-sboms",
                "github-code-search",
                "github-api",
            ],
            "Non-fork, non-archived, non-truncated repositories with a current ecosystem manifest.",
        )
        add(
            ecosystem,
            "high_probability_generation_candidate_count",
            float(signal_count),
            float(candidate_count),
            "repository",
            [
                "nocera-adoption",
                "novikov-policy",
                "wild-sboms",
                "github-code-search",
                "github-api",
            ],
            "Current deterministic generation-workflow signal; not an S3 classification.",
            "npm>=100",
            signal_count >= 100 if ecosystem == "npm" else None,
        )
        add(
            ecosystem,
            "plausible_pre_post_candidate_count",
            float(pre_post_count),
            float(signal_count),
            "repository",
            ["github-api"],
            "At least 365 days before the workflow-path introduction proxy and 365 days after it.",
            "npm>=60",
            pre_post_count >= 60 if ecosystem == "npm" else None,
        )
        add(
            ecosystem,
            "current_resolved_lock_candidate_count",
            float(current_lock_count),
            float(signal_count),
            "repository",
            ["github-api"],
            "Current resolved-lock path among generation-signal candidates.",
        )
        add(
            ecosystem,
            "historical_resolved_lock_coverage",
            lock_rate,
            float(pre_post_count),
            "proportion",
            ["github-api"],
            "Earliest lockfile-path commit is at least 365 days before the "
            "workflow introduction proxy.",
            "npm>=0.80",
            lock_rate >= 0.80 if ecosystem == "npm" else None,
        )
        add(
            ecosystem,
            "osv_fixed_version_coverage",
            osv_rate,
            float(osv["affected_records"]),
            "proportion",
            ["osv-bulk"],
            f"{osv['affected_records_with_fixed']} non-withdrawn affected "
            "records contain a fixed event.",
            ">=0.70",
            osv_rate >= 0.70,
        )
        add(
            ecosystem,
            "ghad_fixed_version_coverage",
            ghad_rate,
            float(ghad["affected_records"]),
            "proportion",
            ["github-advisory-database"],
            f"{ghad['affected_records_with_fixed']} non-withdrawn affected "
            "records contain a fixed event.",
            ">=0.70",
            ghad_rate >= 0.70,
        )
        add(
            ecosystem,
            "potential_control_pool_count",
            float(controls),
            None,
            "repository",
            ["github-100k-sboms"],
            "Researcher-generated snapshot supplies ecosystem/control feasibility "
            "only; treatment seeds excluded.",
            ">=500",
            controls >= 500,
        )
        add(
            ecosystem,
            "potential_control_to_candidate_ratio",
            control_ratio,
            float(signal_count),
            "ratio",
            ["github-100k-sboms", "nocera-adoption", "novikov-policy"],
            "Potential controls per current generation-signal candidate before "
            "eligibility attrition.",
            ">=5",
            control_ratio >= 5.0,
        )
        complexity, complexity_notes = PARSER_COMPLEXITY[ecosystem]
        add(
            ecosystem,
            "parser_complexity_score",
            complexity,
            5.0,
            "ordinal_score",
            ["protocol"],
            complexity_notes,
            "<=3",
            complexity <= 3.0,
        )
        add(
            ecosystem,
            "candidate_without_current_generation_signal_rate",
            false_positive_proxy / candidate_count if candidate_count else 0.0,
            float(candidate_count),
            "proportion",
            [
                "nocera-adoption",
                "novikov-policy",
                "wild-sboms",
                "github-code-search",
                "github-api",
            ],
            "False-positive-risk proxy only; absence of a current signal is not "
            "a confirmed false positive.",
        )
        add(
            ecosystem,
            "phase2_elapsed_time",
            elapsed_seconds,
            None,
            "second",
            ["phase2-execution-log"],
            "Shared wall-clock audit time; repeated for comparison-table completeness.",
        )
        disk_per_repository, hours_per_repository = PLANNING_COSTS[ecosystem]
        planning_repositories = max(signal_count, 100)
        add(
            ecosystem,
            "estimated_phase3_5_disk_gib",
            planning_repositories * disk_per_repository,
            float(planning_repositories),
            "gibibyte",
            ["phase2-planning-model"],
            "Planning estimate for path-focused workflow/dependency history and "
            "intermediate tables at no fewer than 100 candidates; excludes frozen "
            "Phase 1 source cache.",
        )
        add(
            ecosystem,
            "estimated_phase3_5_compute_hours",
            planning_repositories * hours_per_repository,
            float(planning_repositories),
            "compute_hour",
            ["phase2-planning-model"],
            "Single-machine planning estimate at no fewer than 100 candidates; "
            "not an observed benchmark.",
        )
        add(
            ecosystem,
            "control_snapshot_unresolved_records",
            float(control_invalid),
            None,
            "snapshot_record",
            ["github-100k-sboms"],
            "Invalid or identity-unresolved researcher-generated snapshot records.",
        )
    return pl.DataFrame(rows)


def scope_gate_results(metrics: pl.DataFrame) -> dict[str, dict[str, bool]]:
    values = {
        (str(ecosystem), str(metric)): float(value)
        for ecosystem, metric, value in metrics.select("ecosystem", "metric", "value").iter_rows()
    }
    results: dict[str, dict[str, bool]] = {}
    for ecosystem in ECOSYSTEMS:
        checks = {
            "candidate_count": values[(ecosystem, "high_probability_generation_candidate_count")]
            >= 100,
            "pre_post_count": values[(ecosystem, "plausible_pre_post_candidate_count")] >= 60,
            "identity_recovery": values[(ecosystem, "github_identity_recovery_rate")] >= 0.90,
            "fixed_osv": values[(ecosystem, "osv_fixed_version_coverage")] >= 0.70,
            "fixed_ghad": values[(ecosystem, "ghad_fixed_version_coverage")] >= 0.70,
            "control_count": values[(ecosystem, "potential_control_pool_count")] >= 500,
            "control_ratio": values[(ecosystem, "potential_control_to_candidate_ratio")] >= 5,
            "parser_complexity": values[(ecosystem, "parser_complexity_score")] <= 3,
        }
        if ecosystem == "npm":
            checks["historical_lock"] = (
                values[(ecosystem, "historical_resolved_lock_coverage")] >= 0.80
            )
        results[ecosystem] = checks
    return results


def write_scope_audit_report(
    root: Path,
    metrics: pl.DataFrame,
    candidate_audit: pl.DataFrame,
) -> None:
    values = {
        (str(ecosystem), str(metric)): float(value)
        for ecosystem, metric, value in metrics.select("ecosystem", "metric", "value").iter_rows()
    }
    gates = scope_gate_results(metrics)
    table_rows = []
    for ecosystem in ECOSYSTEMS:
        table_rows.append(
            "| "
            + " | ".join(
                [
                    ecosystem,
                    f"{values[(ecosystem, 'ready_source_candidate_count')]:.0f}",
                    f"{values[(ecosystem, 'high_probability_generation_candidate_count')]:.0f}",
                    f"{values[(ecosystem, 'plausible_pre_post_candidate_count')]:.0f}",
                    f"{values[(ecosystem, 'historical_resolved_lock_coverage')]:.1%}",
                    f"{values[(ecosystem, 'osv_fixed_version_coverage')]:.1%}",
                    f"{values[(ecosystem, 'ghad_fixed_version_coverage')]:.1%}",
                    f"{values[(ecosystem, 'potential_control_pool_count')]:.0f}",
                    f"{values[(ecosystem, 'parser_complexity_score')]:.0f}/5",
                    "PASS" if all(gates[ecosystem].values()) else "FAIL",
                ]
            )
            + " |"
        )
    seed_count = candidate_audit.get_column("requested_repository").n_unique()
    recovered_count = (
        candidate_audit.filter(pl.col("github_status") == "available")
        .get_column("requested_repository")
        .n_unique()
    )
    unresolved_count = seed_count - recovered_count
    failed_checks = {
        ecosystem: [name for name, passed in checks.items() if not passed]
        for ecosystem, checks in gates.items()
    }
    table_header = (
        "| Ecosystem | Ready candidates | Generation-signal candidates | "
        "Plausible pre/post | Historical lock | OSV fixed | GHAD fixed | "
        "Potential controls | Parser | Gate |"
    )
    report = f"""# Phase 2 Report — Outcome-Blind Ecosystem Scope Audit

- **Phase:** 2
- **Status:** Completed; no ecosystem passes the frozen scope gate
- **Frozen date:** {FREEZE_DATE.isoformat()}
- **Outcome access:** prohibited and not performed
- **Primary evidence:** `data/processed/scope_audit.parquet`

## Boundary

This audit compared npm, Maven, and PyPI using source provenance, repository
identity, current project-relevant manifests and resolved locks, deterministic
SBOM-generation workflow signals, path-history feasibility, advisory fixed-event
coverage, potential controls, parser complexity, and planning cost. It did not
construct AVDDB, remediation latency, exposure intervals, treatment effects, or
treated/control outcome comparisons.

## Comparative result

{table_header}
|---|---:|---:|---:|---:|---:|---:|---:|---:|---|
{chr(10).join(table_rows)}

The combined audit contains {seed_count} unique recall seeds; {recovered_count}
were reachable through frozen GitHub metadata and {unresolved_count} were
unavailable. Search and Wild records remain recall evidence only.

## Mechanical gate failures

- **npm:** {", ".join(failed_checks["npm"])}
- **Maven:** {", ".join(failed_checks["Maven"])}
- **PyPI:** {", ".join(failed_checks["PyPI"])}

npm retains the lowest parser-complexity risk and the largest nominal control
pool, but it does not satisfy the frozen candidate, pre/post, historical-lock,
identity, or dual-source fixed-version criteria. Maven and PyPI have still
smaller generation-signal pools and fail the parser-complexity criterion; PyPI
also fails frozen OSV fixed-event coverage. The deficits are multiple and
material, not a single minor threshold deviation.

## Candidate-source audit

Nocera and Novikov supplied the high-priority seeds. The bounded Wild expansion
used only valid score/timestamp records and confirmed severe fork/provenance
duplication; it did not add a qualifying target-ecosystem generation candidate.
The final limited code-search fallback was capped at 500 unique repositories and
was independently revalidated with the same structural rules.

## Advisory construct

Fixed-version coverage is the proportion of non-withdrawn affected records with
an explicit `fixed` event. It is not remediation success. OSV and GHAD are
reported separately because their record composition differs. The low npm OSV
coverage is driven by many records without fixed events; those records cannot
enter primary actionable AVDDB under the frozen definition.

## Cost and complexity

The machine-readable table includes `estimated_phase3_5_disk_gib` and
`estimated_phase3_5_compute_hours`. These are planning estimates at a floor of
100 candidates, not observed benchmarks. npm is the only ecosystem with
acceptable parser complexity (2/5); Maven and PyPI are 5/5 because no single
homogeneous resolved-history representation exists.

## Decision implication

No ecosystem can be frozen for the matched longitudinal outcome design under
the current protocol. Proceeding to S3 treatment classification or outcome
construction would require weakening multiple pre-outcome criteria after seeing
the scope evidence. The scientifically defensible branch is a red Phase 2
feasibility closure of the current design, followed by the protocol-prescribed
feasibility/measurement artifact rather than Phase 3–9 outcome analysis.

## Limitations

- GitHub code search is first-page and index/ranking dependent.
- Current workflow absence does not prove historical non-adoption.
- Path-history introduction is a feasibility proxy, not a validated treatment date.
- The 100k+ dataset supplies control feasibility only and is not dependency ground truth.
- Wild revision and origin multiplicity are recall signals, not adoption evidence.
- Planning cost values are researcher estimates.
"""
    output = root / "logs/phase-2-scope-audit-report.md"
    output.write_text(report, encoding="utf-8")


def execute_scope_audit(root: Path) -> tuple[pl.DataFrame, pl.DataFrame]:
    started = time.monotonic()
    wild_seed_path = root / "data/interim/phase2_wild_candidate_seeds.parquet"
    if not wild_seed_path.is_file():
        original_seeds = set(
            _seed_repositories(root / "data/processed/repository_identity_map.parquet")
        )
        wild_seeds = select_wild_candidate_seeds(root, original_seeds)
        wild_seed_path.parent.mkdir(parents=True, exist_ok=True)
        wild_seeds.write_parquet(
            wild_seed_path,
            compression="zstd",
            statistics=True,
        )
    search_seed_path = root / "data/interim/phase2_code_search_seeds.parquet"
    if not search_seed_path.is_file():
        existing_seeds = set(
            _seed_repositories(
                root / "data/processed/repository_identity_map.parquet",
                wild_seed_path,
            )
        )
        search_seeds = collect_code_search_seeds(
            root / "data/cache/github/phase2/http",
            existing_seeds,
        )
        search_seeds.write_parquet(
            search_seed_path,
            compression="zstd",
            statistics=True,
        )
    ready_output = root / "data/interim/phase2_ready_candidate_repository_audit.parquet"
    if ready_output.is_file():
        ready_audit = pl.read_parquet(ready_output)
    else:
        ready_audit = collect_candidate_repository_audit(
            root / "data/processed/repository_identity_map.parquet",
            wild_seed_path,
            root / "data/cache/github/phase2/http",
        )
        ready_output.parent.mkdir(parents=True, exist_ok=True)
        ready_audit.write_parquet(
            ready_output,
            compression="zstd",
            statistics=True,
        )
    search_audit_output = root / "data/interim/phase2_code_search_candidate_audit.parquet"
    if search_audit_output.is_file():
        search_audit = pl.read_parquet(search_audit_output)
    else:
        search_audit = collect_code_search_candidate_audit(
            search_seed_path,
            root / "data/cache/github/phase2/graphql",
        )
        search_audit.write_parquet(
            search_audit_output,
            compression="zstd",
            statistics=True,
        )
    candidate_audit = pl.concat(
        [ready_audit, search_audit],
        how="vertical_relaxed",
    ).sort(["requested_repository", "ecosystem"])
    candidate_output = root / "data/interim/phase2_candidate_repository_audit.parquet"
    candidate_audit.write_parquet(
        candidate_output,
        compression="zstd",
        statistics=True,
    )

    candidate_repositories = set(
        candidate_audit.get_column("canonical_repository").drop_nulls().to_list()
    )
    control_counts, control_invalid = measure_control_pool(
        root / "data/cache/datasets/github-100k-sboms/github_spdx_sbom_sample.zip",
        candidate_repositories,
    )
    osv_metrics = {
        ecosystem: measure_osv_fixed_coverage(root / "data/cache/datasets/osv-bulk" / archive_name)
        for ecosystem, archive_name in OSV_ARCHIVE_NAMES.items()
    }
    ghad_metrics = measure_ghad_fixed_coverage(
        root / "data/cache/datasets/github-advisory-database/advisory-database-d94ad47d.tar.gz"
    )
    elapsed = time.monotonic() - started
    scope_metrics = build_scope_metrics(
        candidate_audit,
        control_counts,
        control_invalid,
        osv_metrics,
        ghad_metrics,
        elapsed_seconds=elapsed,
    )
    output = root / "data/processed/scope_audit.parquet"
    output.parent.mkdir(parents=True, exist_ok=True)
    scope_metrics.write_parquet(output, compression="zstd", statistics=True)
    write_scope_audit_report(root, scope_metrics, candidate_audit)
    return scope_metrics, candidate_audit
