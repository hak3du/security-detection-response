"""Local incident cases and tamper-evident evidence ledger.

The ledger detects accidental or post-hoc modification within this exported
record. It is not a digital signature, trusted timestamp, or WORM store.
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Iterable, TYPE_CHECKING

if TYPE_CHECKING:
    from .detections import Alert
    from .events import SecurityEvent


class CaseStatus(str, Enum):
    OPEN = "open"
    INVESTIGATING = "investigating"
    CONTAINED = "contained"
    CLOSED = "closed"


_ALLOWED_TRANSITIONS = {
    CaseStatus.OPEN: {CaseStatus.INVESTIGATING, CaseStatus.CLOSED},
    CaseStatus.INVESTIGATING: {CaseStatus.CONTAINED, CaseStatus.CLOSED},
    CaseStatus.CONTAINED: {CaseStatus.INVESTIGATING, CaseStatus.CLOSED},
    CaseStatus.CLOSED: set(),
}


@dataclass(frozen=True, slots=True)
class EvidenceEntry:
    sequence: int
    recorded_at: str
    evidence_type: str
    reference: str
    note: str
    previous_hash: str
    entry_hash: str


@dataclass(slots=True)
class EvidenceLedger:
    entries: list[EvidenceEntry] = field(default_factory=list)

    @staticmethod
    def _canonical(payload: dict[str, Any]) -> bytes:
        return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")

    def append(
        self, *, evidence_type: str, reference: str, note: str,
        recorded_at: datetime | None = None,
    ) -> EvidenceEntry:
        if not all(isinstance(value, str) and value.strip() for value in (evidence_type, reference, note)):
            raise ValueError("evidence_type, reference, and note must be non-empty strings")
        timestamp = recorded_at or datetime.now(timezone.utc)
        if not isinstance(timestamp, datetime):
            raise ValueError("recorded_at must be a datetime")
        if timestamp.tzinfo is None:
            raise ValueError("recorded_at must include a timezone")
        previous_hash = self.entries[-1].entry_hash if self.entries else "0" * 64
        payload = {
            "sequence": len(self.entries) + 1,
            "recorded_at": timestamp.astimezone(timezone.utc).isoformat(),
            "evidence_type": evidence_type,
            "reference": reference,
            "note": note,
            "previous_hash": previous_hash,
        }
        digest = hashlib.sha256(self._canonical(payload)).hexdigest()
        entry = EvidenceEntry(**payload, entry_hash=digest)
        self.entries.append(entry)
        return entry

    def verify(self) -> bool:
        previous_hash = "0" * 64
        for expected_sequence, entry in enumerate(self.entries, 1):
            payload = {
                "sequence": entry.sequence,
                "recorded_at": entry.recorded_at,
                "evidence_type": entry.evidence_type,
                "reference": entry.reference,
                "note": entry.note,
                "previous_hash": entry.previous_hash,
            }
            if entry.sequence != expected_sequence or entry.previous_hash != previous_hash:
                return False
            if hashlib.sha256(self._canonical(payload)).hexdigest() != entry.entry_hash:
                return False
            previous_hash = entry.entry_hash
        return True

    def to_list(self) -> list[dict[str, Any]]:
        return [asdict(entry) for entry in self.entries]


@dataclass(slots=True)
class IncidentCase:
    case_id: str
    title: str
    severity: str
    status: CaseStatus = CaseStatus.OPEN
    alert_ids: list[str] = field(default_factory=list)
    ledger: EvidenceLedger = field(default_factory=EvidenceLedger)
    closure_summary: str | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.case_id, str) or not self.case_id.strip():
            raise ValueError("case_id must be a non-empty string")
        if not isinstance(self.title, str) or not self.title.strip():
            raise ValueError("title must be a non-empty string")
        if not isinstance(self.status, CaseStatus):
            raise ValueError("status must be a CaseStatus")
        if not isinstance(self.severity, str) or self.severity not in {"low", "medium", "high", "critical"}:
            raise ValueError("severity must be low, medium, high, or critical")
        if not isinstance(self.alert_ids, list) or not all(
            isinstance(alert_id, str) and alert_id.strip() for alert_id in self.alert_ids
        ):
            raise ValueError("alert_ids must be a list of non-empty strings")
        if len(self.alert_ids) != len(set(self.alert_ids)):
            raise ValueError("alert_ids must be unique")

    def to_dict(self) -> dict[str, Any]:
        return {
            "case_id": self.case_id,
            "title": self.title,
            "severity": self.severity,
            "status": self.status.value,
            "alert_ids": list(self.alert_ids),
            "closure_summary": self.closure_summary,
            "evidence": self.ledger.to_list(),
            "evidence_integrity_verified": self.ledger.verify(),
        }

    def transition(self, new_status: CaseStatus, *, closure_summary: str | None = None) -> None:
        if not isinstance(new_status, CaseStatus):
            raise ValueError("new_status must be a CaseStatus")
        if new_status not in _ALLOWED_TRANSITIONS[self.status]:
            raise ValueError(f"invalid case transition: {self.status.value} -> {new_status.value}")
        if new_status == CaseStatus.CLOSED and not (
            isinstance(closure_summary, str) and closure_summary.strip()
        ):
            raise ValueError("closure_summary is required to close a case")
        self.status = new_status
        if new_status == CaseStatus.CLOSED:
            self.closure_summary = closure_summary.strip()



def build_investigation_case(alerts: Iterable["Alert"], events: Iterable["SecurityEvent"]) -> IncidentCase:
    """Create a deterministic, evidence-linked triage case from one detection run."""
    materialized_alerts = sorted(alerts, key=lambda alert: (alert.first_seen, alert.rule_id, alert.alert_id))
    materialized_events = {event.event_id: event for event in events}
    if not materialized_alerts:
        raise ValueError("at least one alert is required to create an investigation case")

    alert_ids = [alert.alert_id for alert in materialized_alerts]
    case_digest = hashlib.sha256("|".join(alert_ids).encode("utf-8")).hexdigest()[:12].upper()
    severity_rank = {"low": 1, "medium": 2, "high": 3, "critical": 4}
    severity = max((alert.severity for alert in materialized_alerts), key=lambda value: severity_rank[value])
    case = IncidentCase(
        case_id=f"INC-{case_digest}",
        title=f"Detection triage: {len(materialized_alerts)} alert(s)",
        severity=severity,
        alert_ids=alert_ids,
    )

    referenced_event_ids = sorted({event_id for alert in materialized_alerts for event_id in alert.event_ids})
    for alert in materialized_alerts:
        case.ledger.append(
            evidence_type="alert",
            reference=alert.alert_id,
            note=f"{alert.rule_id}: {alert.title}. {alert.rationale}",
        )
    for event_id in referenced_event_ids:
        if event_id not in materialized_events:
            raise ValueError(f"alert references missing event_id: {event_id}")
        event = materialized_events[event_id]
        case.ledger.append(
            evidence_type="event_reference",
            reference=event_id,
            note=f"Source={event.source}; type={event.event_type}; principal={event.principal}; resource={event.resource}",
        )
    return case
