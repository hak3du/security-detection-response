"""Loading and validation for normalized security events."""

from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable


@dataclass(frozen=True, slots=True)
class SecurityEvent:
    event_id: str
    timestamp: datetime
    event_type: str
    source: str
    principal: str
    outcome: str
    resource: str
    attributes: dict[str, Any]

    @classmethod
    def from_mapping(cls, raw: dict[str, Any]) -> "SecurityEvent":
        if not isinstance(raw, dict):
            raise ValueError("Event record must be an object")
        required = ("event_id", "timestamp", "event_type", "source", "principal", "outcome", "resource")
        missing = [key for key in required if key not in raw or raw[key] is None or raw[key] == ""]
        if missing:
            raise ValueError(f"Missing required event fields: {', '.join(missing)}")
        for key in ("event_id", "timestamp", "event_type", "source", "principal", "outcome", "resource"):
            if not isinstance(raw[key], str):
                raise ValueError(f"Event field {key} must be a string")
        if not raw["event_id"].strip():
            raise ValueError("Event field event_id must not be blank")

        timestamp_text = raw["timestamp"]
        try:
            timestamp = datetime.fromisoformat(timestamp_text.replace("Z", "+00:00"))
        except ValueError as exc:
            raise ValueError(f"Invalid ISO-8601 timestamp: {timestamp_text}") from exc
        if timestamp.tzinfo is None:
            raise ValueError("Event timestamp must include a timezone")

        attributes = raw.get("attributes", {})
        if not isinstance(attributes, dict):
            raise ValueError("Event attributes must be a JSON object")

        return cls(
            event_id=str(raw["event_id"]),
            timestamp=timestamp.astimezone(timezone.utc),
            event_type=str(raw["event_type"]),
            source=str(raw["source"]),
            principal=str(raw["principal"]),
            outcome=str(raw["outcome"]).lower(),
            resource=str(raw["resource"]),
            attributes=attributes,
        )


def load_jsonl(path: str | Path) -> list[SecurityEvent]:
    """Load JSON Lines events, rejecting malformed records with line context."""
    events: list[SecurityEvent] = []
    seen_event_ids: set[str] = set()
    for line_number, line in enumerate(Path(path).read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        try:
            raw = json.loads(line)
            if not isinstance(raw, dict):
                raise ValueError("Each JSONL record must be an object")
            event = SecurityEvent.from_mapping(raw)
            if event.event_id in seen_event_ids:
                raise ValueError(f"Duplicate event_id: {event.event_id}")
            seen_event_ids.add(event.event_id)
            events.append(event)
        except (json.JSONDecodeError, ValueError) as exc:
            raise ValueError(f"{path}:{line_number}: {exc}") from exc
    return sorted(events, key=lambda event: (event.timestamp, event.event_id))


def events_from_mappings(rows: Iterable[dict[str, Any]]) -> list[SecurityEvent]:
    events = [SecurityEvent.from_mapping(row) for row in rows]
    identifiers = [event.event_id for event in events]
    if len(identifiers) != len(set(identifiers)):
        raise ValueError("Duplicate event_id in event mappings")
    return sorted(events, key=lambda event: (event.timestamp, event.event_id))
