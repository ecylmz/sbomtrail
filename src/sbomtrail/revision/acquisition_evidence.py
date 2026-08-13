"""Validate and sanitize one complete local-Git acquisition run for release."""

from __future__ import annotations

import hashlib
import json
import os
from collections.abc import Mapping, Sequence
from pathlib import Path
from tempfile import NamedTemporaryFile
from typing import Any
from urllib.parse import urlsplit

import polars as pl

from sbomtrail.io import sha256_file
from sbomtrail.revision.repository_acquisition import (
    ACQUISITION_PROVENANCE_SCHEMA_VERSION,
    ACQUISITION_SOURCE_BUNDLE_PATHS,
    LEGACY_ACQUISITION_PROVENANCE_SCHEMA_VERSION,
    PRIVATE_RESEARCH_WORKSPACE_ROLE,
    PUBLIC_MATERIALIZER_SOURCE_BUNDLE_PATHS,
    PUBLIC_MIRROR_REPOSITORY_ROLE,
    AcquisitionFailure,
    AcquisitionState,
    CodeProvenance,
    CodeProvenanceError,
    CodeProvenanceFailure,
    EvidencePathError,
    LocalGitContract,
    code_provenance_from_payload,
    contained_evidence_path,
    load_local_git_contract,
    node_cache_key,
    validate_git_sha1,
    validate_run_id,
    validate_sha256,
    verify_recorded_code_provenance,
)

_CHECK_COLUMNS = {
    "pinned_tip_resolves": "check_pinned_tip_resolves",
    "is_shallow_repository_is_false": "check_non_shallow",
    "complete_default_tip_ancestry_rev_list": "check_complete_ancestry",
    "every_scientifically_examined_tree_and_blob_resolves": ("check_examined_objects_resolve"),
    "git_fsck_connectivity_only_passes": "check_connectivity_fsck",
}

ACQUISITION_EVIDENCE_SCHEMA: Mapping[str, type[pl.DataType]] = {
    "github_node_id": pl.String,
    "canonical_repository": pl.String,
    "default_branch": pl.String,
    "pinned_default_tip_sha": pl.String,
    "cache_key": pl.String,
    "pinned_ref": pl.String,
    "state": pl.String,
    "failure_reason": pl.String,
    "resolved_tip": pl.String,
    "ancestry_commit_count": pl.Int64,
    "ancestry_sha256": pl.String,
    "check_pinned_tip_resolves": pl.Boolean,
    "check_non_shallow": pl.Boolean,
    "check_complete_ancestry": pl.Boolean,
    "check_examined_objects_resolve": pl.Boolean,
    "check_connectivity_fsck": pl.Boolean,
    "source_snapshot_sha256": pl.String,
    "methodology_sha256": pl.String,
    "executing_repository_role": pl.String,
    "executing_commit": pl.String,
    "executed_source_bundle_sha256": pl.String,
    "private_origin_commit": pl.String,
    "public_mirror_commit": pl.String,
    "access_profile": pl.String,
    "access_profile_sha256": pl.String,
    "acquisition_manifest_sha256": pl.String,
}


class AcquisitionEvidenceError(RuntimeError):
    """The run cannot be published as complete, internally consistent evidence."""


def _canonical_json(value: object) -> bytes:
    text = json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return (text + "\n").encode()


def _write_immutable(path: Path, content: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.is_symlink():
        raise AcquisitionEvidenceError(f"immutable public-evidence path is a symlink: {path}")
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        descriptor = os.open(path, flags, 0o644)
    except FileExistsError:
        if path.read_bytes() != content:
            raise AcquisitionEvidenceError(f"immutable public-evidence collision: {path}") from None
        return
    with os.fdopen(descriptor, "wb") as handle:
        handle.write(content)
        handle.flush()
        os.fsync(handle.fileno())


def _read_json(path: Path) -> dict[str, Any]:
    try:
        value = json.loads(path.read_bytes())
    except (OSError, json.JSONDecodeError) as error:
        raise AcquisitionEvidenceError(f"cannot read valid JSON: {path}") from error
    if not isinstance(value, dict):
        raise AcquisitionEvidenceError(f"JSON root is not an object: {path}")
    return value


def _eligible_snapshots(path: Path) -> dict[tuple[str, str], dict[str, str]]:
    frame = pl.read_parquet(path)
    required = {
        "state",
        "github_node_id",
        "canonical_repository",
        "default_branch",
        "pinned_default_tip_sha",
    }
    missing = sorted(required - set(frame.columns))
    if missing:
        raise AcquisitionEvidenceError(f"repository snapshot lacks columns: {missing}")
    expected: dict[tuple[str, str], dict[str, str]] = {}
    for raw in frame.filter(pl.col("state") == "ELIGIBLE").iter_rows(named=True):
        values: dict[str, str] = {}
        for field in required - {"state"}:
            value = raw.get(field)
            if not isinstance(value, str) or not value:
                raise AcquisitionEvidenceError(
                    f"eligible repository snapshot has no usable {field}"
                )
            values[field] = value
        try:
            validate_git_sha1(values["pinned_default_tip_sha"], field="pinned_default_tip_sha")
        except ValueError as error:
            raise AcquisitionEvidenceError(str(error)) from error
        key = (values["github_node_id"], values["pinned_default_tip_sha"])
        if key in expected:
            raise AcquisitionEvidenceError(f"duplicate eligible node/tip in source snapshot: {key}")
        expected[key] = values
    if not expected:
        raise AcquisitionEvidenceError("repository snapshot has no eligible node/tip pairs")
    return expected


def _contained_relative_path(cache_root: Path, value: object) -> tuple[Path, str]:
    if not isinstance(value, str) or not value:
        raise AcquisitionEvidenceError("summary manifest path must be a non-empty string")
    relative = Path(value)
    if relative.is_absolute() or ".." in relative.parts:
        raise AcquisitionEvidenceError("summary manifest path escapes the acquisition cache")
    try:
        resolved = contained_evidence_path(cache_root, cache_root / relative, expected="file")
    except EvidencePathError as error:
        raise AcquisitionEvidenceError(str(error)) from error
    return resolved, relative.as_posix()


def _validate_public_remote(manifest: Mapping[str, Any], canonical: str) -> None:
    remote = manifest.get("remote_url")
    if not isinstance(remote, str):
        raise AcquisitionEvidenceError("acquisition manifest lacks remote_url")
    parsed = urlsplit(remote)
    expected_path = f"/{canonical}.git"
    if (
        parsed.scheme != "https"
        or parsed.hostname != "github.com"
        or parsed.username is not None
        or parsed.password is not None
        or parsed.query
        or parsed.fragment
        or parsed.path.lower() != expected_path.lower()
    ):
        raise AcquisitionEvidenceError(
            "acquisition manifest violates public_unauthenticated_only transport"
        )


def _count(values: Sequence[str]) -> dict[str, int]:
    result: dict[str, int] = {}
    for value in values:
        result[value] = result.get(value, 0) + 1
    return dict(sorted(result.items()))


def _source_hash(provenance: CodeProvenance, path: str) -> str:
    hashes = {item.path: item.sha256 for item in provenance.executed_source_files}
    try:
        return hashes[path]
    except KeyError as error:
        raise AcquisitionEvidenceError(f"source bundle lacks required path: {path}") from error


def _validate_common_fields(
    record: Mapping[str, Any],
    *,
    run_id: str,
    contract: LocalGitContract,
    source_sha: str,
    code_provenance: CodeProvenance,
    record_schema_version: int,
    node_id: str,
    tip: str,
) -> None:
    expected = {
        "schema_version": record_schema_version,
        "run_id": run_id,
        "methodology_sha256": contract.methodology_sha256,
        "access_profile": contract.access_profile,
        "source_snapshot_sha256": source_sha,
        "code_provenance": code_provenance.payload(),
        "github_node_id": node_id,
        "pinned_default_tip_sha": tip,
    }
    mismatched = [key for key, value in expected.items() if record.get(key) != value]
    if mismatched:
        raise AcquisitionEvidenceError(
            f"mixed or incompatible acquisition record fields: {sorted(mismatched)}"
        )


def _cross_repository_bridge(
    acquisition: CodeProvenance,
    public_materializer: CodeProvenance,
    *,
    public_repository_root: Path,
    requested_public_mirror_commit: str | None,
) -> tuple[dict[str, object] | None, str]:
    if public_materializer.executing_repository_role != PUBLIC_MIRROR_REPOSITORY_ROLE:
        raise AcquisitionEvidenceError("materializer executor is not the public mirror")
    if acquisition.executing_repository_role == PUBLIC_MIRROR_REPOSITORY_ROLE:
        mirror_commit = acquisition.executing_commit
        if requested_public_mirror_commit not in {None, mirror_commit}:
            raise AcquisitionEvidenceError("public execution mirror commit override mismatch")
        return None, mirror_commit
    if acquisition.executing_repository_role != PRIVATE_RESEARCH_WORKSPACE_ROLE:
        raise AcquisitionEvidenceError("acquisition executor role cannot be bridged")
    if requested_public_mirror_commit is None:
        raise AcquisitionEvidenceError(
            "private acquisition requires an explicit public mirror commit"
        )
    mirror_provenance = CodeProvenance(
        schema_version=ACQUISITION_PROVENANCE_SCHEMA_VERSION,
        executing_repository_role=PUBLIC_MIRROR_REPOSITORY_ROLE,
        executing_commit=requested_public_mirror_commit,
        executed_source_files=acquisition.executed_source_files,
        executed_source_bundle_sha256=acquisition.executed_source_bundle_sha256,
        private_origin_commit=acquisition.executing_commit,
        public_mirror_commit=requested_public_mirror_commit,
    )
    try:
        verify_recorded_code_provenance(
            public_repository_root,
            mirror_provenance,
            expected_paths=ACQUISITION_SOURCE_BUNDLE_PATHS,
        )
    except CodeProvenanceError as error:
        if error.reason in {
            CodeProvenanceFailure.SOURCE_COMMIT_MISMATCH,
            CodeProvenanceFailure.SOURCE_HASH_MISMATCH,
        }:
            raise AcquisitionEvidenceError(
                "cross-repository source bundle path/hash mismatch"
            ) from error
        raise
    private_hashes = {item.path: item.sha256 for item in acquisition.executed_source_files}
    bridge = {
        "schema_version": 1,
        "bridge_semantics": "SOURCE_BUNDLE_EQUIVALENCE_NOT_SHARED_GIT_ANCESTRY",
        "private_origin_commit": acquisition.executing_commit,
        "private_origin_commit_status": "EXTERNAL_METADATA_NOT_LOCALLY_VERIFIED",
        "public_mirror_commit": requested_public_mirror_commit,
        "public_validator_commit": public_materializer.executing_commit,
        "source_files_sha256": dict(sorted(private_hashes.items())),
        "source_bundle_sha256": acquisition.executed_source_bundle_sha256,
    }
    return bridge, requested_public_mirror_commit


def _evidence_row(
    manifest: Mapping[str, Any],
    *,
    expected: Mapping[str, str],
    manifest_sha: str,
    source_sha: str,
    code_provenance: CodeProvenance,
    public_mirror_commit: str,
    contract: LocalGitContract,
) -> dict[str, object]:
    node_id = expected["github_node_id"]
    tip = expected["pinned_default_tip_sha"]
    canonical = expected["canonical_repository"]
    expected_values = {
        "canonical_repository": canonical,
        "default_branch": expected["default_branch"],
        "cache_key": node_cache_key(node_id),
        "cache_key_basis": "github_node_id",
        "pinned_ref": f"refs/sbomtrail/pinned/{tip}",
    }
    mismatched = [key for key, value in expected_values.items() if manifest.get(key) != value]
    if mismatched:
        raise AcquisitionEvidenceError(f"manifest identity/ref mismatch: {sorted(mismatched)}")
    _validate_public_remote(manifest, canonical)

    try:
        state = AcquisitionState(str(manifest["state"]))
    except (KeyError, ValueError) as error:
        raise AcquisitionEvidenceError("manifest has an invalid acquisition state") from error
    failure_value = manifest.get("failure_reason")
    if failure_value is None:
        failure: AcquisitionFailure | None = None
    else:
        try:
            failure = AcquisitionFailure(str(failure_value))
        except ValueError as error:
            raise AcquisitionEvidenceError("manifest has an invalid failure reason") from error
    if state is AcquisitionState.COMPLETE and failure is not None:
        raise AcquisitionEvidenceError("COMPLETE acquisition cannot carry a failure reason")
    if state is AcquisitionState.INDETERMINATE and failure is None:
        raise AcquisitionEvidenceError("INDETERMINATE acquisition must retain its failure reason")

    checks = manifest.get("checks")
    if not isinstance(checks, dict) or set(checks) != set(contract.completeness_checks):
        raise AcquisitionEvidenceError("manifest check set differs from the frozen contract")
    if any(not isinstance(checks[key], bool) for key in contract.completeness_checks):
        raise AcquisitionEvidenceError("manifest completeness checks must be booleans")
    if state is AcquisitionState.COMPLETE and not all(checks.values()):
        raise AcquisitionEvidenceError("COMPLETE acquisition has a failed completeness check")

    ancestry_count = manifest.get("ancestry_commit_count")
    valid_count = (
        isinstance(ancestry_count, int)
        and not isinstance(ancestry_count, bool)
        and ancestry_count >= 0
    )
    if not valid_count:
        raise AcquisitionEvidenceError("manifest has an invalid ancestry commit count")
    ancestry_sha = manifest.get("ancestry_sha256")
    if ancestry_sha is not None:
        if not isinstance(ancestry_sha, str):
            raise AcquisitionEvidenceError("manifest has an invalid ancestry SHA-256")
        try:
            validate_sha256(ancestry_sha, field="ancestry_sha256")
        except ValueError as error:
            raise AcquisitionEvidenceError(str(error)) from error
    resolved_tip = manifest.get("resolved_tip")
    if resolved_tip is not None and not isinstance(resolved_tip, str):
        raise AcquisitionEvidenceError("manifest has an invalid resolved tip")
    if state is AcquisitionState.COMPLETE and (
        resolved_tip != tip or ancestry_count == 0 or ancestry_sha is None
    ):
        raise AcquisitionEvidenceError("COMPLETE acquisition lacks verified ancestry evidence")

    row: dict[str, object] = {
        "github_node_id": node_id,
        "canonical_repository": canonical,
        "default_branch": expected["default_branch"],
        "pinned_default_tip_sha": tip,
        "cache_key": expected_values["cache_key"],
        "pinned_ref": expected_values["pinned_ref"],
        "state": state.value,
        "failure_reason": failure.value if failure else None,
        "resolved_tip": resolved_tip,
        "ancestry_commit_count": ancestry_count,
        "ancestry_sha256": ancestry_sha,
        "source_snapshot_sha256": source_sha,
        "methodology_sha256": contract.methodology_sha256,
        "executing_repository_role": code_provenance.executing_repository_role,
        "executing_commit": code_provenance.executing_commit,
        "executed_source_bundle_sha256": code_provenance.executed_source_bundle_sha256,
        "private_origin_commit": code_provenance.private_origin_commit,
        "public_mirror_commit": public_mirror_commit,
        "access_profile": contract.access_profile,
        "access_profile_sha256": hashlib.sha256(contract.access_profile.encode()).hexdigest(),
        "acquisition_manifest_sha256": manifest_sha,
    }
    for source, destination in _CHECK_COLUMNS.items():
        row[destination] = checks[source]
    return row


def validate_acquisition_run(
    *,
    repository_snapshot_path: Path,
    methodology_path: Path,
    cache_root: Path,
    summary_path: Path,
    public_repository_root: Path,
    public_materializer_code_provenance: CodeProvenance,
    public_mirror_commit: str | None = None,
) -> tuple[pl.DataFrame, dict[str, object]]:
    """Validate a whole run and return only the allowlisted public evidence."""

    try:
        cache_root = contained_evidence_path(cache_root, cache_root, expected="directory")
        summary_path = contained_evidence_path(cache_root, summary_path, expected="file")
        methodology_path = contained_evidence_path(
            methodology_path.parent, methodology_path, expected="file"
        )
        repository_snapshot_path = contained_evidence_path(
            repository_snapshot_path.parent,
            repository_snapshot_path,
            expected="file",
        )
    except EvidencePathError as error:
        raise AcquisitionEvidenceError(str(error)) from error
    contract = load_local_git_contract(methodology_path)
    if contract.access_profile != "public_unauthenticated_only":
        raise AcquisitionEvidenceError("only public_unauthenticated_only may be released")
    source_sha = sha256_file(repository_snapshot_path)
    expected = _eligible_snapshots(repository_snapshot_path)
    summary_bytes = summary_path.read_bytes()
    summary_sha = hashlib.sha256(summary_bytes).hexdigest()
    summary = _read_json(summary_path)
    summary_schema_version = summary.get("schema_version")
    if summary_schema_version not in {
        LEGACY_ACQUISITION_PROVENANCE_SCHEMA_VERSION,
        ACQUISITION_PROVENANCE_SCHEMA_VERSION,
    }:
        raise AcquisitionEvidenceError("diagnostic_only_pre_hardening: unsupported run schema")
    run_id = summary.get("run_id")
    if not isinstance(run_id, str):
        raise AcquisitionEvidenceError("run summary lacks a run_id")
    try:
        validate_run_id(run_id)
    except ValueError as error:
        raise AcquisitionEvidenceError(str(error)) from error
    expected_summary_path = cache_root / "runs" / run_id / "summary.json"
    if summary_path != expected_summary_path:
        raise AcquisitionEvidenceError("summary path differs from its validated run_id path")
    try:
        code_provenance = code_provenance_from_payload(summary.get("code_provenance"))
        if code_provenance.schema_version != summary_schema_version:
            raise AcquisitionEvidenceError("run and code provenance schema versions differ")
        parsed_materializer = code_provenance_from_payload(
            public_materializer_code_provenance.payload()
        )
        if tuple(item.path for item in parsed_materializer.executed_source_files) != tuple(
            sorted(PUBLIC_MATERIALIZER_SOURCE_BUNDLE_PATHS)
        ):
            raise AcquisitionEvidenceError("materializer source bundle path set mismatch")
        verify_recorded_code_provenance(
            public_repository_root,
            parsed_materializer,
            expected_paths=PUBLIC_MATERIALIZER_SOURCE_BUNDLE_PATHS,
        )
        if code_provenance.executing_repository_role == PUBLIC_MIRROR_REPOSITORY_ROLE:
            verify_recorded_code_provenance(
                public_repository_root,
                code_provenance,
                expected_paths=ACQUISITION_SOURCE_BUNDLE_PATHS,
            )
        elif code_provenance.schema_version == LEGACY_ACQUISITION_PROVENANCE_SCHEMA_VERSION:
            try:
                verify_recorded_code_provenance(
                    public_repository_root,
                    code_provenance,
                    expected_paths=ACQUISITION_SOURCE_BUNDLE_PATHS,
                )
            except CodeProvenanceError as error:
                if error.reason is not CodeProvenanceFailure.COMMIT_NOT_FOUND:
                    raise
            else:
                raise AcquisitionEvidenceError("diagnostic_only_role_misattributed")
        bridge, validated_public_mirror_commit = _cross_repository_bridge(
            code_provenance,
            parsed_materializer,
            public_repository_root=public_repository_root,
            requested_public_mirror_commit=public_mirror_commit,
        )
    except AcquisitionEvidenceError:
        raise
    except (RuntimeError, ValueError) as error:
        raise AcquisitionEvidenceError(f"diagnostic_only_pre_hardening: {error}") from error
    summary_expected = {
        "methodology_sha256": contract.methodology_sha256,
        "access_profile": contract.access_profile,
        "source_snapshot_sha256": source_sha,
        "repository_count": len(expected),
    }
    mismatch = [key for key, value in summary_expected.items() if summary.get(key) != value]
    if mismatch:
        raise AcquisitionEvidenceError(f"partial or mixed run summary fields: {sorted(mismatch)}")
    methodology_bundle_path = "configs/revision_v1/methodology.yaml"
    if _source_hash(code_provenance, methodology_bundle_path) != contract.methodology_sha256:
        raise AcquisitionEvidenceError(
            "acquisition source bundle does not authenticate the frozen methodology"
        )
    if _source_hash(parsed_materializer, methodology_bundle_path) != contract.methodology_sha256:
        raise AcquisitionEvidenceError(
            "materializer source bundle does not authenticate the frozen methodology"
        )
    entries = summary.get("manifests")
    if not isinstance(entries, list) or len(entries) != len(expected):
        raise AcquisitionEvidenceError("run summary does not cover every eligible node/tip")

    rows: list[dict[str, object]] = []
    observed: set[tuple[str, str]] = set()
    states: list[str] = []
    failures: list[str] = []
    for entry in entries:
        if not isinstance(entry, dict):
            raise AcquisitionEvidenceError("run summary manifest entry is not an object")
        manifest_path, manifest_relative = _contained_relative_path(
            cache_root, entry.get("manifest_path")
        )
        manifest_bytes = manifest_path.read_bytes()
        manifest_sha = hashlib.sha256(manifest_bytes).hexdigest()
        if entry.get("manifest_sha256") != manifest_sha:
            raise AcquisitionEvidenceError("manifest SHA-256 does not match run summary")
        manifest = _read_json(manifest_path)
        node_id = manifest.get("github_node_id")
        tip = manifest.get("pinned_default_tip_sha")
        if not isinstance(node_id, str) or not isinstance(tip, str):
            raise AcquisitionEvidenceError("manifest lacks a node/tip identity")
        key = (node_id, tip)
        if key in observed:
            raise AcquisitionEvidenceError(f"duplicate acquisition manifest for node/tip: {key}")
        if key not in expected:
            raise AcquisitionEvidenceError(f"unexpected acquisition manifest node/tip: {key}")
        observed.add(key)
        _validate_common_fields(
            manifest,
            run_id=run_id,
            contract=contract,
            source_sha=source_sha,
            code_provenance=code_provenance,
            record_schema_version=summary_schema_version,
            node_id=node_id,
            tip=tip,
        )
        cache_key = node_cache_key(node_id)
        expected_manifest_relative = f"runs/{run_id}/manifests/{cache_key}-{tip}.json"
        if manifest_relative != expected_manifest_relative:
            raise AcquisitionEvidenceError("manifest path differs from its node/tip run path")
        expected_pinned_ref = f"refs/sbomtrail/pinned/{tip}"
        if entry.get("cache_key") != cache_key or entry.get("pinned_ref") != expected_pinned_ref:
            raise AcquisitionEvidenceError("run summary cache key or pinned ref mismatch")
        checkpoint_path = cache_root / "runs" / run_id / "checkpoints" / f"{cache_key}-{tip}.json"
        try:
            checkpoint_path = contained_evidence_path(cache_root, checkpoint_path, expected="file")
        except EvidencePathError as error:
            raise AcquisitionEvidenceError(str(error)) from error
        checkpoint = _read_json(checkpoint_path)
        _validate_common_fields(
            checkpoint,
            run_id=run_id,
            contract=contract,
            source_sha=source_sha,
            code_provenance=code_provenance,
            record_schema_version=summary_schema_version,
            node_id=node_id,
            tip=tip,
        )
        if (
            checkpoint.get("manifest_path") != manifest_relative
            or checkpoint.get("manifest_sha256") != manifest_sha
            or checkpoint.get("state") != manifest.get("state")
        ):
            raise AcquisitionEvidenceError("checkpoint does not authenticate its manifest")
        row = _evidence_row(
            manifest,
            expected=expected[key],
            manifest_sha=manifest_sha,
            source_sha=source_sha,
            code_provenance=code_provenance,
            public_mirror_commit=validated_public_mirror_commit,
            contract=contract,
        )
        repository_relative = manifest.get("repository_path")
        expected_repository_relative = f"repositories/{cache_key}.git"
        if repository_relative != expected_repository_relative:
            raise AcquisitionEvidenceError("manifest repository evidence path mismatch")
        try:
            contained_evidence_path(
                cache_root,
                cache_root / expected_repository_relative,
                expected="directory",
            )
        except EvidencePathError as error:
            raise AcquisitionEvidenceError(str(error)) from error
        rows.append(row)
        states.append(str(row["state"]))
        if row["failure_reason"] is not None:
            failures.append(str(row["failure_reason"]))
    if observed != set(expected):
        raise AcquisitionEvidenceError("run omits one or more eligible node/tip pairs")
    state_counts = _count(states)
    failure_counts = _count(failures)
    state_counts_match = summary.get("state_counts") == state_counts
    failure_counts_match = summary.get("failure_counts") == failure_counts
    if not state_counts_match or not failure_counts_match:
        raise AcquisitionEvidenceError("run summary aggregate counts do not match manifests")

    frame = pl.DataFrame(
        rows,
        schema=ACQUISITION_EVIDENCE_SCHEMA,
        strict=True,
    ).sort(["github_node_id", "pinned_default_tip_sha"])
    provenance: dict[str, object] = {
        "schema_version": ACQUISITION_PROVENANCE_SCHEMA_VERSION,
        "source_snapshot_sha256": source_sha,
        "methodology_sha256": contract.methodology_sha256,
        "acquisition_code_provenance": code_provenance.payload(),
        "public_materializer_code_provenance": public_materializer_code_provenance.payload(),
        "cross_repository_bridge": bridge,
        "access_profile": contract.access_profile,
        "access_profile_sha256": hashlib.sha256(contract.access_profile.encode()).hexdigest(),
        "acquisition_summary_sha256": summary_sha,
        "repository_count": frame.height,
        "state_counts": state_counts,
        "failure_counts": failure_counts,
    }
    return frame, provenance


def materialize_acquisition_evidence(
    *,
    repository_snapshot_path: Path,
    methodology_path: Path,
    cache_root: Path,
    summary_path: Path,
    output_directory: Path,
    public_repository_root: Path,
    public_materializer_code_provenance: CodeProvenance,
    public_mirror_commit: str | None = None,
) -> dict[str, str]:
    """Write deterministic sanitized Parquet evidence and a timestamp-free manifest."""

    frame, provenance = validate_acquisition_run(
        repository_snapshot_path=repository_snapshot_path,
        methodology_path=methodology_path,
        cache_root=cache_root,
        summary_path=summary_path,
        public_repository_root=public_repository_root,
        public_materializer_code_provenance=public_materializer_code_provenance,
        public_mirror_commit=public_mirror_commit,
    )
    if output_directory.is_symlink():
        raise AcquisitionEvidenceError("public evidence output directory is a symlink")
    output_directory.mkdir(parents=True, exist_ok=True)
    try:
        output_directory = contained_evidence_path(
            output_directory, output_directory, expected="directory"
        )
    except EvidencePathError as error:
        raise AcquisitionEvidenceError(str(error)) from error
    parquet_path = output_directory / "git_acquisition_evidence.parquet"
    temporary: Path | None = None
    try:
        with NamedTemporaryFile(dir=output_directory, suffix=".parquet", delete=False) as handle:
            temporary = Path(handle.name)
        frame.write_parquet(temporary, compression="zstd", statistics=True)
        content = temporary.read_bytes()
        _write_immutable(parquet_path, content)
        temporary.unlink()
        temporary = None
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)
    parquet_sha = sha256_file(parquet_path)
    content_manifest = {
        **provenance,
        "schema_fields": list(ACQUISITION_EVIDENCE_SCHEMA),
        "outputs": {parquet_path.name: parquet_sha},
        "excluded_sensitive_or_local_fields": [
            "repository_path",
            "remote_url",
            "failure_detail",
            "started_at",
            "completed_at",
            "examined_objects",
            "run_id",
            "manifest_path",
        ],
    }
    manifest_path = output_directory / "git_acquisition_evidence.manifest.json"
    manifest_bytes = _canonical_json(content_manifest)
    _write_immutable(manifest_path, manifest_bytes)
    return {
        parquet_path.name: parquet_sha,
        manifest_path.name: hashlib.sha256(manifest_bytes).hexdigest(),
    }
