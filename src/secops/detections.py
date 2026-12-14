"""Explainable, deterministic detections over normalized security events."""

from __future__ import annotations

from dataclasses import asdict, dataclass
from datetime import timedelta
from typing import Iterable

from .events import SecurityEvent


@dataclass(frozen=True, slots=True)
class Alert:
    alert_id: str
    rule_id: str
    title: str
    severity: str
    confidence: str
    principal: str
    event_ids: tuple[str, ...]
    rationale: str
    first_seen: str
    last_seen: str

    def to_dict(self) -> dict[str, object]:
        result = asdict(self)
        result["event_ids"] = list(self.event_ids)
        return result


def detect_authentication_bursts(
    events: Iterable[SecurityEvent], threshold: int = 5, window_minutes: int = 10
) -> list[Alert]:
    """Alert when one principal has >= threshold failed logins in a time window."""
    if threshold < 2:
        raise ValueError("threshold must be at least 2")
    if window_minutes < 1:
        raise ValueError("window_minutes must be positive")

    failures = [event for event in events
                if event.event_type == "authentication" and event.outcome == "failure"]
    by_principal: dict[str, list[SecurityEvent]] = {}
    for event in failures:
        by_principal.setdefault(event.principal, []).append(event)

    alerts: list[Alert] = []
    window = timedelta(minutes=window_minutes)
    for principal, principal_events in sorted(by_principal.items()):
        principal_events.sort(key=lambda event: (event.timestamp, event.event_id))
        for start in range(len(principal_events)):
            matched = [event for event in principal_events[start:]
                       if event.timestamp - principal_events[start].timestamp <= window]
            if len(matched) >= threshold:
                selected = matched[:]
                ids = tuple(event.event_id for event in selected)
                alert_id = f"AUTH-BURST-{principal}-{ids[0]}-{ids[-1]}"
                alerts.append(Alert(
                    alert_id=alert_id,
                    rule_id="AUTH-001",
                    title="Repeated authentication failures",
                    severity="high",
                    confidence="medium",
                    principal=principal,
                    event_ids=ids,
                    rationale=(f"{len(selected)} failed authentication events for {principal} "
                               f"occurred within {window_minutes} minutes. Investigate source "
                               "context, MFA outcomes, and whether a successful login followed."),
                    first_seen=selected[0].timestamp.isoformat(),
                    last_seen=selected[-1].timestamp.isoformat(),
                ))
                break
    return alerts


def detect_privileged_role_assignment(events: Iterable[SecurityEvent]) -> list[Alert]:
    """Flag successful privileged role assignments for investigation."""
    alerts: list[Alert] = []
    for event in sorted(events, key=lambda item: (item.timestamp, item.event_id)):
        role = str(event.attributes.get("role", "")).lower()
        privileged = bool(event.attributes.get("privileged", False)) or role in {
            "global administrator", "domain admins", "administrator", "security administrator"
        }
        if (event.event_type == "role_assignment" and event.outcome == "success" and privileged):
            alerts.append(Alert(
                alert_id=f"PRIV-ASSIGN-{event.event_id}",
                rule_id="IAM-002",
                title="Privileged role assignment",
                severity="high",
                confidence="high",
                principal=event.principal,
                event_ids=(event.event_id,),
                rationale=f"Principal {event.principal} was assigned privileged role {role or 'unspecified'}. "
                          "Verify approval, actor identity, scope, and business justification.",
                first_seen=event.timestamp.isoformat(),
                last_seen=event.timestamp.isoformat(),
            ))
    return alerts


def run_detections(events: Iterable[SecurityEvent]) -> list[Alert]:
    materialized = list(events)
    alerts = detect_authentication_bursts(materialized)
    alerts.extend(detect_privileged_role_assignment(materialized))
    return sorted(alerts, key=lambda alert: (alert.first_seen, alert.rule_id, alert.alert_id))
