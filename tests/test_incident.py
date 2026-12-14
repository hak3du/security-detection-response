from dataclasses import replace
from datetime import datetime, timezone

import pytest

from secops.incident import CaseStatus, EvidenceLedger, IncidentCase


FIXED_TIME = datetime(2026, 12, 14, 10, 0, tzinfo=timezone.utc)


def test_evidence_ledger_verifies_and_chains_entries():
    ledger = EvidenceLedger()
    first = ledger.append(evidence_type="alert", reference="AUTH-001", note="Initial alert", recorded_at=FIXED_TIME)
    second = ledger.append(evidence_type="event", reference="evt-42", note="Reviewed source event", recorded_at=FIXED_TIME)
    assert second.previous_hash == first.entry_hash
    assert ledger.verify()


def test_evidence_ledger_detects_modified_entry():
    ledger = EvidenceLedger()
    entry = ledger.append(evidence_type="alert", reference="A-1", note="Original", recorded_at=FIXED_TIME)
    ledger.entries[0] = replace(entry, note="Changed")
    assert not ledger.verify()


def test_evidence_requires_complete_metadata_and_timezone():
    ledger = EvidenceLedger()
    with pytest.raises(ValueError, match="non-empty"):
        ledger.append(evidence_type="alert", reference="", note="note", recorded_at=FIXED_TIME)
    with pytest.raises(ValueError, match="timezone"):
        ledger.append(evidence_type="alert", reference="A-1", note="note", recorded_at=datetime(2026, 12, 14))


def test_case_enforces_valid_transitions_and_closure_summary():
    case = IncidentCase(case_id="INC-001", title="Suspicious sign-in", severity="high", alert_ids=["A-1"])
    with pytest.raises(ValueError, match="closure_summary"):
        case.transition(CaseStatus.CLOSED)
    case.transition(CaseStatus.INVESTIGATING)
    case.transition(CaseStatus.CONTAINED)
    case.transition(CaseStatus.CLOSED, closure_summary="Access reviewed and sessions revoked.")
    assert case.status is CaseStatus.CLOSED
    assert case.closure_summary == "Access reviewed and sessions revoked."


def test_closed_case_cannot_be_reopened():
    case = IncidentCase(case_id="INC-002", title="Test", severity="low")
    case.transition(CaseStatus.CLOSED, closure_summary="False positive.")
    with pytest.raises(ValueError, match="invalid case transition"):
        case.transition(CaseStatus.INVESTIGATING)


def test_case_rejects_duplicate_alert_ids():
    with pytest.raises(ValueError, match="unique"):
        IncidentCase(case_id="INC-003", title="Test", severity="medium", alert_ids=["A", "A"])
