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


def test_case_serializes_integrity_verified_evidence():
    case = IncidentCase(case_id="INC-004", title="Evidence test", severity="medium")
    case.ledger.append(evidence_type="alert", reference="A-1", note="Alert evidence", recorded_at=FIXED_TIME)
    payload = case.to_dict()
    assert payload["evidence_integrity_verified"] is True
    assert payload["evidence"][0]["reference"] == "A-1"


def test_build_investigation_case_links_alerts_and_source_events():
    from secops.detections import detect_authentication_bursts
    from secops.events import load_jsonl
    from secops.incident import build_investigation_case
    from pathlib import Path

    fixture = Path(__file__).parents[1] / "data/events/authentication.jsonl"
    events = load_jsonl(fixture)
    alerts = detect_authentication_bursts(events)
    case = build_investigation_case(alerts, events)
    assert case.status is CaseStatus.OPEN
    assert case.alert_ids == [alerts[0].alert_id]
    assert case.ledger.verify()
    assert {entry.evidence_type for entry in case.ledger.entries} == {"alert", "event_reference"}


def test_build_investigation_case_rejects_missing_source_event():
    from secops.detections import Alert
    from secops.incident import build_investigation_case

    alert = Alert("A-1", "AUTH-001", "Test", "high", "medium", "user", ("missing",), "reason",
                  "2026-12-14T10:00:00+00:00", "2026-12-14T10:00:00+00:00")
    with pytest.raises(ValueError, match="missing event_id"):
        build_investigation_case([alert], [])


def test_case_rejects_invalid_alert_id_collection():
    with pytest.raises(ValueError, match="list of non-empty strings"):
        IncidentCase(case_id="INC-005", title="Bad IDs", severity="low", alert_ids=["A-1", None])


def test_case_rejects_non_string_closure_summary():
    case = IncidentCase(case_id="INC-006", title="Bad closure", severity="low")
    with pytest.raises(ValueError, match="closure_summary"):
        case.transition(CaseStatus.CLOSED, closure_summary=123)


def test_evidence_ledger_rejects_non_string_metadata():
    ledger = EvidenceLedger()
    with pytest.raises(ValueError, match="non-empty strings"):
        ledger.append(evidence_type="alert", reference="A-1", note=None, recorded_at=FIXED_TIME)
