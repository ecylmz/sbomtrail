"""Outcome-blind history replay, population comparison, and advisory modules."""

from sbomtrail.revision.dependency_history import (
    DependencyEvidenceMode,
    EcosystemPathSpec,
    PathFamily,
    assess_dependency_evidence,
    scan_project_history,
)
from sbomtrail.revision.evidence_ledger import (
    EvidenceLedgerContract,
    LedgerIntegrityError,
    canonical_json,
    load_evidence_ledger_contract,
    stable_record_id,
)
from sbomtrail.revision.local_git import (
    collect_lineage_diagnostics,
    path_exists,
    scan_first_parent_history,
)
from sbomtrail.revision.temporal import (
    EvidenceClassification,
    assess_temporal_observability,
    find_introduction_proxy,
    shift_utc_calendar_months,
)

__all__ = [
    "EvidenceLedgerContract",
    "DependencyEvidenceMode",
    "EcosystemPathSpec",
    "EvidenceClassification",
    "LedgerIntegrityError",
    "PathFamily",
    "assess_dependency_evidence",
    "assess_temporal_observability",
    "canonical_json",
    "collect_lineage_diagnostics",
    "find_introduction_proxy",
    "load_evidence_ledger_contract",
    "path_exists",
    "scan_first_parent_history",
    "scan_project_history",
    "shift_utc_calendar_months",
    "stable_record_id",
]
