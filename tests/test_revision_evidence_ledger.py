from __future__ import annotations

from datetime import UTC, datetime

import pyarrow as pa
import pytest

from sbomtrail.revision.evidence_ledger import (
    LedgerIntegrityError,
    canonical_json,
    load_evidence_ledger_contract,
    stable_record_id,
)


def test_contract_builds_typed_arrow_schemas() -> None:
    contract = load_evidence_ledger_contract()
    workflow = contract.tables["workflow_invocation"].schema
    assert workflow.field("classification").type == pa.dictionary(pa.int8(), pa.string())
    assert contract.tables["source_request"].schema.field("body_sha256").type == pa.binary(32)
    assert contract.tables["run_manifest"].schema.field("started_at").type == pa.timestamp(
        "us", tz="UTC"
    )


def test_canonical_json_and_ids_are_order_independent() -> None:
    left = {"repository": "owner/repo", "nested": {"b": 2, "a": 1}}
    right = {"nested": {"a": 1, "b": 2}, "repository": "owner/repo"}
    assert canonical_json(left) == canonical_json(right)
    assert stable_record_id("repository_snapshot", left) == stable_record_id(
        "repository_snapshot", right
    )
    assert len(stable_record_id("repository_snapshot", left)) == 64


def test_row_validation_rejects_bad_enum_and_duplicate_primary_key() -> None:
    contract = load_evidence_ledger_contract()
    row = {
        "run_id": "run",
        "failure_id": "failure",
        "repository_id": None,
        "ecosystem": None,
        "stage": "retrieval",
        "error_class": "timeout",
        "retry_count": 1,
        "retry_exhausted": True,
        "completeness_consequence": "INCOMPLETE",
        "classification_consequence": "INDETERMINATE",
    }
    with pytest.raises(LedgerIntegrityError, match="duplicate primary key"):
        contract.validate_rows("failure_exclusion", [row, row])
    with pytest.raises(LedgerIntegrityError, match="enum decision"):
        contract.validate_rows(
            "failure_exclusion", [{**row, "classification_consequence": "MAYBE"}]
        )


def test_scientific_schema_excludes_runtime_timestamps() -> None:
    contract = load_evidence_ledger_contract()
    assert "retrieved_at_utc" not in contract.scientific_schema("source_request").names
    assert "started_at" not in contract.scientific_schema("run_manifest").names
    assert "completed_at" not in contract.scientific_schema("run_manifest").names
    assert "pinned_tip_committer_date" in contract.scientific_schema("repository_snapshot").names


def test_classification_requires_normalized_evidence_link() -> None:
    contract = load_evidence_ledger_contract()
    repository = {
        "run_id": "r",
        "repository_id": "repo",
        "requested_identity": "Owner/Repo",
        "normalized_requested_identity": "owner/repo",
        "canonical_repository": "owner/repo",
        "github_node_id": "N",
        "github_database_id": 1,
        "redirect_alias_status": "UNCHANGED",
        "html_url": "https://github.com/owner/repo",
        "default_branch": "main",
        "pinned_default_tip_sha": "a" * 40,
        "pinned_tip_committer_date": datetime(2026, 1, 1, tzinfo=UTC),
        "fork": False,
        "archived": False,
        "disabled": False,
        "retrieval_complete": True,
        "failure_reason": None,
    }
    decision = {
        "run_id": "r",
        "classification_id": "c",
        "repository_id": "repo",
        "ecosystem": "npm",
        "observation_window_months": 12,
        "workflow_classification": "POSITIVE",
        "temporal_classification": "POSITIVE",
        "dependency_classification": "NEGATIVE",
        "advisory_classification": "POSITIVE",
        "retrieval_completeness": "INCOMPLETE",
        "final_classification": "NEGATIVE",
        "reason_code": "dependency_absent_v1",
    }
    with pytest.raises(LedgerIntegrityError, match="classification requires"):
        contract.validate_ledger(
            {"repository_snapshot": [repository], "classification_decision": [decision]}
        )


def test_negative_requires_complete_retrieval() -> None:
    contract = load_evidence_ledger_contract()
    decision = {
        "run_id": "r",
        "classification_id": "c",
        "repository_id": "repo",
        "ecosystem": "npm",
        "observation_window_months": 12,
        "workflow_classification": "POSITIVE",
        "temporal_classification": "POSITIVE",
        "dependency_classification": "NEGATIVE",
        "advisory_classification": "POSITIVE",
        "retrieval_completeness": "INCOMPLETE",
        "final_classification": "NEGATIVE",
        "reason_code": "dependency_absent_v1",
    }
    typed = contract.validate_rows("classification_decision", [decision])
    with pytest.raises(LedgerIntegrityError, match="NEGATIVE requires COMPLETE"):
        contract._validate_decisions({"classification_decision": typed})
