"""Deterministic candidate identities shared by discovery and nominal-pool inputs."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping, Sequence
from typing import Any

import pyarrow as pa  # type: ignore[import-untyped]

from sbomtrail.identity import normalize_github_repository
from sbomtrail.revision.github_discovery import QueryRetrieval

CANDIDATE_IDENTITY_SCHEMA = pa.schema(
    [
        pa.field("candidate_record_id", pa.string(), nullable=False),
        pa.field("github_node_id", pa.string(), nullable=False),
        pa.field("requested_identity", pa.string(), nullable=False),
        pa.field("normalized_requested_identity", pa.string(), nullable=False),
        pa.field("known_aliases_json", pa.string(), nullable=False),
        pa.field("canonical_repository", pa.string(), nullable=False),
        pa.field("candidate_source_provenance_json", pa.string(), nullable=False),
    ]
)


def canonical_json(value: object) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def candidate_identity_rows(
    *,
    queries: Sequence[QueryRetrieval],
    repositories: Sequence[Mapping[str, Any]],
    ready_repositories: Sequence[Mapping[str, Any]] = (),
    dynamic_query_iterations: Mapping[str, int] | None = None,
) -> list[dict[str, str]]:
    dynamic_iterations = dict(dynamic_query_iterations or {})
    query_ids = {query.query_id for query in queries}
    if set(dynamic_iterations) - query_ids or any(
        not isinstance(iteration, int) or isinstance(iteration, bool) or iteration < 1
        for iteration in dynamic_iterations.values()
    ):
        raise ValueError("candidate dynamic-query iteration evidence is invalid")
    memberships_by_node: dict[str, list[dict[str, Any]]] = {}
    for query in queries:
        iteration = dynamic_iterations.get(query.query_id)
        if query.query_id in dynamic_iterations and any(
            membership.channel != "reverse_external_coordinate"
            for membership in query.memberships
        ):
            raise ValueError("dynamic query membership channel contradicts its iteration")
        if query.query_id not in dynamic_iterations and any(
            membership.channel == "reverse_external_coordinate"
            for membership in query.memberships
        ):
            raise ValueError("reverse-query membership lacks authenticated iteration evidence")
        for membership in query.memberships:
            memberships_by_node.setdefault(membership.repository_node_id, []).append(
                {
                    "query_id": membership.query_id,
                    "channel": membership.channel,
                    "partition_id": membership.partition_id,
                    "requested_identity": membership.repository_full_name,
                    "path": membership.path,
                    "blob_sha": membership.blob_sha,
                    "repository_database_id": membership.repository_database_id,
                    "retrieval_stage": "dynamic" if iteration is not None else "static",
                    "iteration": iteration,
                }
            )
    ready_by_node: dict[str, dict[str, str]] = {}
    for repository in ready_repositories:
        try:
            node = str(repository["github_node_id"])
            requested = str(repository["requested_identity"])
            canonical = normalize_github_repository(str(repository["canonical_repository"]))
            pinned_tip = str(repository["pinned_tip"])
        except (KeyError, TypeError, ValueError) as exception:
            raise ValueError("ready candidate membership evidence is incomplete") from exception
        if not node or len(pinned_tip) != 40:
            raise ValueError("ready candidate membership evidence is incomplete")
        normalized_requested = normalize_github_repository(requested)
        row = {
            "requested_identity": requested,
            "normalized_requested_identity": normalized_requested,
            "canonical_repository": canonical,
            "pinned_tip": pinned_tip,
        }
        prior = ready_by_node.get(node)
        if prior is not None and prior != row:
            raise ValueError("ready candidate membership evidence contradicts")
        ready_by_node[node] = row
    repository_by_node: dict[str, str] = {}
    for repository in repositories:
        node = str(repository.get("github_node_id", ""))
        canonical = str(repository.get("canonical_repository", ""))
        if not node or not canonical:
            raise ValueError("candidate canonical repository evidence is incomplete")
        normalized_canonical = normalize_github_repository(canonical)
        prior_canonical = repository_by_node.get(node)
        if prior_canonical is not None and prior_canonical != normalized_canonical:
            raise ValueError("candidate canonical repository evidence contradicts")
        repository_by_node[node] = normalized_canonical
    if not repository_by_node:
        raise ValueError("candidate identity ledger must not be empty")
    if set(memberships_by_node) - set(repository_by_node):
        raise ValueError("candidate membership lacks canonical repository evidence")
    if set(ready_by_node) - set(repository_by_node):
        raise ValueError("ready candidate membership lacks canonical repository evidence")
    rows: list[dict[str, str]] = []
    for node in sorted(repository_by_node):
        canonical = repository_by_node[node]
        evidence = sorted(
            memberships_by_node.get(node, []),
            key=lambda item: (
                str(item["query_id"]),
                str(item["partition_id"]),
                str(item["path"]),
                str(item["blob_sha"]),
            ),
        )
        ready_membership = ready_by_node.get(node)
        if ready_membership is not None and ready_membership["canonical_repository"] != canonical:
            raise ValueError("ready candidate membership contradicts canonical repository")
        requested_values = sorted(
            {
                str(item["requested_identity"])
                for item in evidence
            }
            | (
                {ready_membership["requested_identity"]}
                if ready_membership is not None
                else set()
            ),
            key=lambda value: (normalize_github_repository(value), value),
        )
        requested = requested_values[0] if requested_values else canonical
        normalized_requested = normalize_github_repository(requested)
        known_aliases = tuple(
            sorted(
                {
                    normalize_github_repository(value)
                    for value in requested_values
                    if normalize_github_repository(value)
                    not in {normalized_requested, canonical}
                }
            )
        )
        source_provenance = canonical_json(
            {
                "recall_memberships": evidence,
                "ready_source_membership": ready_membership,
            }
        )
        record_payload = {
            "github_node_id": node,
            "requested_identity": requested,
            "normalized_requested_identity": normalized_requested,
            "known_aliases": list(known_aliases),
            "canonical_repository": canonical,
            "candidate_source_provenance_json": source_provenance,
        }
        rows.append(
            {
                "candidate_record_id": hashlib.sha256(
                    canonical_json(record_payload).encode()
                ).hexdigest(),
                "github_node_id": node,
                "requested_identity": requested,
                "normalized_requested_identity": normalized_requested,
                "known_aliases_json": canonical_json(list(known_aliases)),
                "canonical_repository": canonical,
                "candidate_source_provenance_json": source_provenance,
            }
        )
    return sorted(rows, key=lambda row: row["candidate_record_id"])


def candidate_identity_table(
    *,
    queries: Sequence[QueryRetrieval],
    repositories: Sequence[Mapping[str, Any]],
    ready_repositories: Sequence[Mapping[str, Any]] = (),
    dynamic_query_iterations: Mapping[str, int] | None = None,
) -> pa.Table:
    return pa.Table.from_pylist(
        candidate_identity_rows(
            queries=queries,
            repositories=repositories,
            ready_repositories=ready_repositories,
            dynamic_query_iterations=dynamic_query_iterations,
        ),
        schema=CANDIDATE_IDENTITY_SCHEMA,
    )
