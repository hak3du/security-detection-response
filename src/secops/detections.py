"""Explainable, deterministic detections over normalized security events."""
from __future__ import annotations

from collections import deque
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


def _ordered(events: Iterable[SecurityEvent]) -> list[SecurityEvent]:
    return sorted(events, key=lambda event: (event.timestamp, event.event_id))


def detect_authentication_bursts(
    events: Iterable[SecurityEvent], threshold: int = 5, window_minutes: int = 10
) -> list[Alert]:
    """Return the densest qualifying failure window per principal."""
    if threshold < 2:
        raise ValueError("threshold must be at least 2")
    if window_minutes < 1:
        raise ValueError("window_minutes must be positive")

    failures = [
        event for event in events
        if event.event_type == "authentication" and event.outcome == "failure"
    ]
    by_principal: dict[str, list[SecurityEvent]] = {}
    for event in failures:
        by_principal.setdefault(event.principal, []).append(event)

    alerts: list[Alert] = []
    window = timedelta(minutes=window_minutes)
    for principal, principal_events in sorted(by_principal.items()):
        ordered = _ordered(principal_events)
        left = 0
        best_left = best_right = 0
        best_size = 0
        for right, event in enumerate(ordered):
            while event.timestamp - ordered[left].timestamp > window:
                left += 1
            candidate_size = right - left + 1
            if candidate_size > best_size:
                best_left, best_right, best_size = left, right + 1, candidate_size
        if best_size < threshold:
            continue

        best = ordered[best_left:best_right]
        ids = tuple(event.event_id for event in best)
        alerts.append(Alert(
            alert_id=f"AUTH-BURST-{ids[0]}-{ids[-1]}",
            rule_id="AUTH-001",
            title="Repeated authentication failures",
            severity="high",
            confidence="medium",
            principal=principal,
            event_ids=ids,
            rationale=(
                f"{len(best)} failed authentication events for {principal} occurred "
                f"within {window_minutes} minutes. Review source diversity, MFA "
                "outcomes, account sensitivity, and any subsequent successful sign-in."
            ),
            first_seen=best[0].timestamp.isoformat(),
            last_seen=best[-1].timestamp.isoformat(),
        ))
    return alerts


def _auth_context(event: SecurityEvent) -> tuple[str, str, str]:
    """Return explicit identity context; missing fields never match populated fields."""
    attrs = event.attributes
    return tuple(
        str(attrs.get(key, "")).strip().lower()
        for key in ("source_ip", "device_id", "session_id")
    )


def detect_failure_then_success(
    events: Iterable[SecurityEvent], failure_threshold: int = 3, window_minutes: int = 10
) -> list[Alert]:
    """Correlate failures and success only within principal/provider/context.

    When source IP, device ID, or session ID is present, it participates in the
    correlation key. Missing context is not treated as a wildcard.
    """
    if failure_threshold < 1:
        raise ValueError("failure_threshold must be positive")
    if window_minutes < 1:
        raise ValueError("window_minutes must be positive")

    groups: dict[tuple[str, str, tuple[str, str, str]], list[SecurityEvent]] = {}
    for event in events:
        if event.event_type == "authentication":
            key = (event.principal, event.source, _auth_context(event))
            groups.setdefault(key, []).append(event)

    alerts: list[Alert] = []
    window = timedelta(minutes=window_minutes)
    for (principal, provider, context), principal_events in sorted(groups.items()):
        recent_failures: deque[SecurityEvent] = deque()
        for event in _ordered(principal_events):
            while recent_failures and event.timestamp - recent_failures[0].timestamp > window:
                recent_failures.popleft()

            if event.outcome == "failure":
                recent_failures.append(event)
                continue
            if event.outcome != "success":
                continue

            if len(recent_failures) >= failure_threshold:
                evidence = list(recent_failures) + [event]
                ids = tuple(item.event_id for item in evidence)
                context_labels = [
                    label for label, value in zip(("source IP", "device", "session"), context) if value
                ]
                confidence = "high" if context_labels else "medium"
                context_note = (
                    " Correlated context: " + ", ".join(context_labels) + "."
                    if context_labels else
                    " No source IP, device, or session identifier was available; corroborate independently."
                )
                alerts.append(Alert(
                    alert_id=f"AUTH-SEQUENCE-{event.event_id}",
                    rule_id="AUTH-002",
                    title="Successful sign-in after repeated failures",
                    severity="high" if confidence == "medium" else "critical",
                    confidence=confidence,
                    principal=principal,
                    event_ids=ids,
                    rationale=(
                        f"A successful authentication for {principal} via {provider} followed "
                        f"{len(recent_failures)} failed attempts within {window_minutes} minutes."
                        f"{context_note} Validate user intent, MFA, source/device, and session activity."
                    ),
                    first_seen=evidence[0].timestamp.isoformat(),
                    last_seen=event.timestamp.isoformat(),
                ))
            recent_failures.clear()
    return sorted(alerts, key=lambda alert: (alert.first_seen, alert.alert_id))


def detect_privileged_role_assignment(events: Iterable[SecurityEvent]) -> list[Alert]:
    """Flag successful privileged role assignments for investigation."""
    alerts: list[Alert] = []
    privileged_roles = {
        "global administrator", "domain admins", "administrator",
        "security administrator", "privileged role administrator",
    }
    for event in _ordered(events):
        role = str(event.attributes.get("role", "")).strip().lower()
        privileged = event.attributes.get("privileged") is True or role in privileged_roles
        if event.event_type != "role_assignment" or event.outcome != "success" or not privileged:
            continue
        actor = str(event.attributes.get("actor", "unknown"))
        alerts.append(Alert(
            alert_id=f"PRIV-ASSIGN-{event.event_id}",
            rule_id="IAM-002",
            title="Privileged role assignment",
            severity="high",
            confidence="high",
            principal=event.principal,
            event_ids=(event.event_id,),
            rationale=(
                f"Actor {actor} assigned privileged role {role or 'unspecified'} to "
                f"{event.principal}. Verify approval, actor identity, scope, and "
                "business justification."
            ),
            first_seen=event.timestamp.isoformat(),
            last_seen=event.timestamp.isoformat(),
        ))
    return alerts


def run_detections(events: Iterable[SecurityEvent]) -> list[Alert]:
    materialized = list(events)
    alerts = detect_authentication_bursts(materialized)
    alerts.extend(detect_failure_then_success(materialized))
    alerts.extend(detect_privileged_role_assignment(materialized))
    return sorted(alerts, key=lambda alert: (alert.first_seen, alert.rule_id, alert.alert_id))
